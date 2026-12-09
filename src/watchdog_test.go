package main

import (
	"os"
	"strings"
	"testing"
)

// The "Download .md" file must never contain a secret.
func TestHandoffHasNoSecrets(t *testing.T) {
	cfg := defaultConfig()
	cfg.TeamsWebhook = "https://prod.logic.azure.com/workflows/SECRETTEAMS999"
	cfg.DiscordWebhook = "https://discord.com/api/webhooks/123/SECRETDISCORD999"
	cfg.Telegram = TelegramCfg{Token: "123456:SECRETTELEGRAM999", ChatID: "42"}
	cfg.Unifi = []UnifiCfg{{Name: "Home", URL: "https://192.168.1.1", APIKey: "SECRETKEY123", AllSites: true}}
	cfg.Auth = AuthCfg{Hash: "SECRETHASH", Secret: "SECRETCOOKIE", Salt: "SECRETSALT"}
	md := buildHandoff(&cfg, nil, newStore(os.DevNull))
	for _, s := range []string{"SECRETTEAMS999", "SECRETDISCORD999", "SECRETTELEGRAM999", "SECRETKEY123", "SECRETHASH", "SECRETCOOKIE", "SECRETSALT"} {
		if strings.Contains(md, s) {
			t.Fatalf("handoff leaks %s", s)
		}
	}
	if !strings.Contains(md, repoURL) {
		t.Fatal("handoff should point at the repo")
	}
}

func baseIn() settingsIn {
	var in settingsIn
	in.Name, in.Hostname, in.Timezone, in.Port = "WatchDog", "watchdog", "Europe/London", 80
	in.Tripwire.Ports = map[string]string{"21": "FTP"}
	in.Tripwire.Flash, in.Tripwire.Cooldown = 60, 10
	in.Network.Mode = "dhcp"
	return in
}

func TestAlertSettings(t *testing.T) {
	cases := []struct {
		name    string
		edit    func(*settingsIn)
		wantErr bool
	}{
		{"discord ok", func(i *settingsIn) { i.Discord = "https://discord.com/api/webhooks/1234567/abc-DEF_1" }, false},
		{"discord wrong host", func(i *settingsIn) { i.Discord = "https://evil.example/api/webhooks/1/x" }, true},
		{"telegram ok", func(i *settingsIn) {
			i.Telegram.Token, i.Telegram.ChatID = "123456789:AAEabcdefghijklmnopqrstuvwxyz012345", "-1001234567890"
		}, false},
		{"telegram channel name", func(i *settingsIn) {
			i.Telegram.Token, i.Telegram.ChatID = "123456789:AAEabcdefghijklmnopqrstuvwxyz012345", "@my_alerts"
		}, false},
		{"telegram no chat", func(i *settingsIn) { i.Telegram.Token = "123456789:AAEabcdefghijklmnopqrstuvwxyz012345" }, true},
		{"telegram bad token", func(i *settingsIn) { i.Telegram.Token, i.Telegram.ChatID = "nope", "42" }, true},
		{"monitor ok", func(i *settingsIn) {
			i.Monitors = []Monitor{{Name: "NAS", Type: "tcp", Target: "192.168.1.10:445"}, {Type: "http", Target: "192.168.1.20"}, {Type: "dns", Target: "192.168.1.8 nas.home"}}
		}, false},
		{"monitor bad tcp", func(i *settingsIn) { i.Monitors = []Monitor{{Type: "tcp", Target: "192.168.1.10"}} }, true},
		{"monitor bad type", func(i *settingsIn) { i.Monitors = []Monitor{{Type: "ping", Target: "x"}} }, true},
	}
	for _, c := range cases {
		in := baseIn()
		c.edit(&in)
		_, err := buildConfig(defaultConfig(), in)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v, wantErr=%v", c.name, err, c.wantErr)
		}
	}
	// removing works and keeps the others
	old := defaultConfig()
	old.DiscordWebhook, old.TeamsWebhook = "https://discord.com/api/webhooks/1/x", "https://x.logic.azure.com/w"
	in := baseIn()
	in.Discord = "-"
	c, err := buildConfig(old, in)
	if err != nil || c.DiscordWebhook != "" || c.TeamsWebhook == "" {
		t.Fatalf("remove discord: %v %+v", err, c)
	}
	// a blank box keeps what's saved
	in = baseIn()
	c, _ = buildConfig(old, in)
	if c.DiscordWebhook == "" || c.TeamsWebhook == "" {
		t.Fatal("blank should keep saved webhooks")
	}
	if http := c.Monitors; len(http) != 0 {
		t.Fatal("no monitors expected")
	}
}

func TestMonitorNormalises(t *testing.T) {
	m, err := validateMonitor(Monitor{Type: "HTTP", Target: " 192.168.1.20/ "})
	if err != nil || m.Target != "http://192.168.1.20/" || m.Name == "" {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestTelegramEscapes(t *testing.T) {
	n := &Notifier{name: "Dog <1>", pageURL: func() string { return "" }}
	msg := n.telegramMsg(alertMsg{Title: "a<b", Text: "**bold** & <script>", Level: lvlBad}, "42")
	text := msg["text"].(string)
	if strings.Contains(text, "<script>") || !strings.Contains(text, "<b>bold</b>") || !strings.Contains(text, "&amp;") || strings.Contains(text, "Dog <1>") {
		t.Fatalf("bad escaping: %q", text)
	}
	if msg["disable_notification"] != false {
		t.Fatal("bad alerts must make a sound")
	}
}

func TestSSHKeys(t *testing.T) {
	k := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl sam@laptop"
	key, fp, comment, err := parseSSHKey(k)
	if err != nil || comment != "sam@laptop" || !strings.HasPrefix(fp, "SHA256:") || strings.Contains(key, "sam@") {
		t.Fatalf("%q %q %q %v", key, fp, comment, err)
	}
	if _, _, _, err := parseSSHKey("-----BEGIN OPENSSH PRIVATE KEY-----"); err == nil {
		t.Fatal("private key accepted")
	}
}

// A decoy removed in Setup must stay removed after a restart.
func TestSavedDecoysReplaceDefaults(t *testing.T) {
	f := t.TempDir() + "/config.json"
	if err := os.WriteFile(f, []byte(`{"tripwire":{"ports":{"12121":"FTP"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(f)
	if err != nil || len(c.Tripwire.Ports) != 1 || c.Tripwire.Ports["12121"] != "FTP" {
		t.Fatalf("got %v %v", c.Tripwire.Ports, err)
	}
	if len(defaultPorts) != 7 {
		t.Fatal("defaults were modified")
	}
}
