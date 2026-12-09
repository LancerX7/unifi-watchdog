package main

// Alerts go to Microsoft Teams and/or Discord, via webhooks set on the Setup page.
//
//   Teams:   a Workflows webhook ("Send webhook alerts to a channel"); the message is an
//            Adaptive Card. The same payload also works with old Office 365 connector URLs.
//   Discord: a channel webhook; the message is an embed. "Quiet" notices are sent silently.
//   Telegram: a bot token (from @BotFather) + chat ID; sent with the Bot API's sendMessage.
//
// Each destination has its own queue that retries until delivered, so alerts raised while
// the internet is down arrive once it's back.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type level int

const (
	lvlBad level = iota
	lvlGood
	lvlWarn
	lvlQuiet
)

type alertMsg struct {
	Title string
	Text  string // lines separated by \n; **bold** works on both
	Level level
}

// Notifier fans every message out to each configured destination.
type Notifier struct {
	name    string        // shown on every message, e.g. "WatchDog (Office)"
	pageURL func() string // link back to the page
	targets []*target
}

type target struct {
	kind   string // "teams" | "discord" | "telegram"
	url    string
	chat   string // telegram chat ID
	n      *Notifier
	mu     sync.Mutex
	queue  []alertMsg
	wake   chan struct{}
	client *http.Client
}

const maxQueue = 30

// newNotifier returns nil when no webhook is set (every method is nil-safe).
func newNotifier(teamsURL, discordURL string, tg TelegramCfg, name string, pageURL func() string) *Notifier {
	n := &Notifier{name: name, pageURL: pageURL}
	if teamsURL != "" {
		n.targets = append(n.targets, &target{kind: "teams", url: teamsURL})
	}
	if discordURL != "" {
		n.targets = append(n.targets, &target{kind: "discord", url: discordURL})
	}
	if tg.Token != "" && tg.ChatID != "" {
		n.targets = append(n.targets, &target{kind: "telegram", url: "https://api.telegram.org/bot" + tg.Token + "/sendMessage", chat: tg.ChatID})
	}
	if len(n.targets) == 0 {
		return nil
	}
	for _, t := range n.targets {
		t.n, t.wake, t.client = n, make(chan struct{}, 1), &http.Client{Timeout: 20 * time.Second}
		go t.loop()
	}
	return n
}

// webhookHost is the host:port a webhook posts to (used by the Internet check).
func webhookHost(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Hostname() == "" {
		return ""
	}
	port := p.Port()
	if port == "" {
		port = "443"
	}
	return p.Hostname() + ":" + port
}

func (n *Notifier) enqueue(m alertMsg) {
	if n == nil {
		return
	}
	for _, t := range n.targets {
		t.mu.Lock()
		t.queue = append(t.queue, m)
		if len(t.queue) > maxQueue {
			t.queue = t.queue[len(t.queue)-maxQueue:]
		}
		t.mu.Unlock()
		select {
		case t.wake <- struct{}{}:
		default:
		}
	}
}

// pending is the number of messages still waiting, per destination ("teams" -> 2).
func (n *Notifier) pending() map[string]int {
	out := map[string]int{}
	if n == nil {
		return out
	}
	for _, t := range n.targets {
		t.mu.Lock()
		out[t.kind] = len(t.queue)
		t.mu.Unlock()
	}
	return out
}

func (t *target) loop() {
	for {
		t.mu.Lock()
		var m *alertMsg
		if len(t.queue) > 0 {
			m = &t.queue[0]
		}
		t.mu.Unlock()
		if m == nil {
			<-t.wake
			continue
		}
		wait, err := t.post(*m)
		if err != nil {
			log.Printf("%s: %v (retry in %s)", t.kind, err, wait)
			select {
			case <-time.After(wait):
			case <-t.wake:
				time.Sleep(2 * time.Second)
			}
			continue
		}
		t.mu.Lock()
		t.queue = t.queue[1:]
		t.mu.Unlock()
		time.Sleep(2 * time.Second) // stay under both services' rate limits
	}
}

func (t *target) post(m alertMsg) (time.Duration, error) {
	var payload any
	switch t.kind {
	case "discord":
		payload = t.n.discordMsg(m)
	case "telegram":
		payload = t.n.telegramMsg(m, t.chat)
	default:
		payload = t.n.teamsCard(m)
	}
	b, _ := json.Marshal(payload)
	resp, err := t.client.Post(t.url, "application/json", bytes.NewReader(b))
	if err != nil {
		// never log the URL: for Telegram it contains the bot token
		if inner := errors.Unwrap(err); inner != nil {
			err = inner
		}
		return 30 * time.Second, fmt.Errorf("send failed: %s", shortErr(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	switch {
	case resp.StatusCode == 429:
		wait := 30 * time.Second
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			wait = time.Duration(s)*time.Second + time.Second
		}
		var rl struct {
			RetryAfter float64 `json:"retry_after"` // Discord puts it in the body
			Params     struct {
				RetryAfter float64 `json:"retry_after"` // Telegram
			} `json:"parameters"`
		}
		if json.Unmarshal(body, &rl) == nil {
			if r := max(rl.RetryAfter, rl.Params.RetryAfter); r > 0 {
				wait = time.Duration(r*float64(time.Second)) + time.Second
			}
		}
		return wait, fmt.Errorf("rate limited")
	case resp.StatusCode >= 500:
		return 30 * time.Second, fmt.Errorf("HTTP %d", resp.StatusCode)
	case resp.StatusCode >= 400:
		// bad request / deleted webhook: log and drop, retrying won't help
		log.Printf("%s: HTTP %d, dropping message: %s", t.kind, resp.StatusCode, strings.TrimSpace(string(body)))
		return 0, nil
	}
	return 0, nil
}

// ---- Teams: Adaptive Card ----

func textBlock(text string, extra map[string]any) map[string]any {
	b := map[string]any{"type": "TextBlock", "text": text, "wrap": true}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

// teamsCard: a small name line, a coloured title, one TextBlock per line of text (Teams
// ignores single newlines inside a block) and an "Open WatchDog" button.
func (n *Notifier) teamsCard(m alertMsg) map[string]any {
	color := map[level]string{lvlBad: "attention", lvlGood: "good", lvlWarn: "warning", lvlQuiet: "default"}[m.Level]
	body := []any{
		textBlock(n.name, map[string]any{"size": "Small", "isSubtle": true, "spacing": "None"}),
		textBlock(m.Title, map[string]any{"size": "Large", "weight": "Bolder", "color": color, "spacing": "Small"}),
	}
	gap := false
	for _, line := range strings.Split(m.Text, "\n") {
		if strings.TrimSpace(line) == "" {
			gap = true
			continue
		}
		sp := "None"
		if gap {
			sp = "Medium"
		}
		body = append(body, textBlock(line, map[string]any{"spacing": sp}))
		gap = false
	}
	body = append(body, textBlock(time.Now().Format("Mon 2 Jan 15:04:05"), map[string]any{"size": "Small", "isSubtle": true, "spacing": "Medium"}))
	content := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard", "version": "1.4", "body": body,
		"msteams": map[string]any{"width": "Full"},
	}
	if u := n.pageURL(); u != "" {
		content["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": "Open " + n.name, "url": u}}
	}
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content":     content,
		}},
	}
}

// ---- Discord: embed ----

func (n *Notifier) discordMsg(m alertMsg) map[string]any {
	color := map[level]int{lvlBad: 0xD4483B, lvlGood: 0x2F9E5B, lvlWarn: 0xE8A33D, lvlQuiet: 0x8A8478}[m.Level]
	e := map[string]any{
		"title": clip(m.Title, 250), "description": clip(m.Text, 4000), "color": color,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"footer":    map[string]string{"text": n.name},
	}
	if u := n.pageURL(); u != "" {
		e["url"] = u
	}
	msg := map[string]any{"username": clip(n.name, 80), "embeds": []any{e}}
	if m.Level == lvlGood || m.Level == lvlQuiet {
		msg["flags"] = 4096 // silent: shows in the channel, no phone buzz
	}
	return msg
}

// ---- Telegram: HTML message ----

var boldRe = regexp.MustCompile(`\*\*(.+?)\*\*`)

func (n *Notifier) telegramMsg(m alertMsg, chat string) map[string]any {
	body := boldRe.ReplaceAllString(html.EscapeString(m.Text), "<b>$1</b>")
	text := "<b>" + html.EscapeString(m.Title) + "</b>\n" + body + "\n\n<i>" + html.EscapeString(n.name) + "</i>"
	if u := n.pageURL(); u != "" {
		text += ` · <a href="` + html.EscapeString(u) + `">open</a>`
	}
	return map[string]any{
		"chat_id": chat, "text": clip(text, 4000), "parse_mode": "HTML",
		"disable_web_page_preview": true,
		"disable_notification":     m.Level == lvlGood || m.Level == lvlQuiet,
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// ---- message helpers used by the rest of the program ----

// Down alert: one message for everything that went down this sweep.
func (n *Notifier) Down(rs []Result) {
	if n == nil || len(rs) == 0 {
		return
	}
	title := "🔴 " + rs[0].Name + " is DOWN"
	if len(rs) > 1 {
		title = fmt.Sprintf("🔴 %d things are DOWN", len(rs))
	}
	var lines []string
	for i, r := range rs {
		if i == 15 {
			lines = append(lines, fmt.Sprintf("…and %d more", len(rs)-15))
			break
		}
		lines = append(lines, fmt.Sprintf("**%s** · %s: %s", r.Name, r.Group, clip(r.Detail, 180)))
	}
	lines = append(lines, "", "The light on the WatchDog box is flashing. Mute it on the page if it's known.")
	n.enqueue(alertMsg{Title: title, Level: lvlBad, Text: strings.Join(lines, "\n")})
}

// Up alert: recovery message (silent on Discord).
func (n *Notifier) Up(ups []UpEvent) {
	if n == nil || len(ups) == 0 {
		return
	}
	title := "🟢 " + ups[0].R.Name + " is back up"
	if len(ups) > 1 {
		title = fmt.Sprintf("🟢 %d things are back up", len(ups))
	}
	var lines []string
	for i, u := range ups {
		if i == 15 {
			lines = append(lines, fmt.Sprintf("…and %d more", len(ups)-15))
			break
		}
		lines = append(lines, fmt.Sprintf("**%s** · down for %s", u.R.Name, ago(u.Down)))
	}
	n.enqueue(alertMsg{Title: title, Level: lvlGood, Text: strings.Join(lines, "\n")})
}

// Info is a general notice. quiet = silent on Discord, plain colour on Teams.
func (n *Notifier) Info(title, desc string, quiet bool) {
	if n == nil {
		return
	}
	l := lvlWarn
	if quiet {
		l = lvlQuiet
	}
	n.enqueue(alertMsg{Title: title, Level: l, Text: desc})
}
