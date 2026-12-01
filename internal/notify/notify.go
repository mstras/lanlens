// Package notify sends alerts to URL-configured targets (Apprise-style, stdlib only).
//
//	https://chat.googleapis.com/v1/spaces/...   Google Chat webhook (or gchat://SPACE/KEY/TOKEN)
//	https://discord.com/api/webhooks/...        Discord webhook
//	https://hooks.slack.com/services/...        Slack webhook
//	ntfy://ntfy.sh/topic  ntfy+http://host/topic ntfy (user:pass@ supported)
//	gotify://host/APPTOKEN                       Gotify
//	pushover://USERKEY@APPTOKEN                  Pushover
//	webhook+https://host/path                    generic JSON POST {title, body, ts}
//	smtp://user:pass@smtp.gmail.com:587/?from=a@x&to=b@y   email
package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

var client = &http.Client{Timeout: 10 * time.Second}

func Send(targets []string, title, body string) {
	for _, t := range targets {
		go func(t string) {
			if err := send(t, title, body); err != nil {
				log.Printf("notify %s: %v", redact(t), err)
			}
		}(t)
	}
}

func redact(u string) string {
	if p, err := url.Parse(u); err == nil {
		return p.Scheme + "://" + p.Host
	}
	return "?"
}

func postJSON(u string, v any, hdr map[string]string) error {
	b, _ := json.Marshal(v)
	req, err := http.NewRequest("POST", u, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func send(target, title, body string) error {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return err
	}
	switch u.Scheme {
	case "gchat":
		parts := strings.Split(strings.Trim(u.Host+u.Path, "/"), "/")
		if len(parts) != 3 {
			return fmt.Errorf("gchat://SPACE/KEY/TOKEN expected")
		}
		return postJSON(fmt.Sprintf("https://chat.googleapis.com/v1/spaces/%s/messages?key=%s&token=%s", parts[0], parts[1], parts[2]),
			map[string]string{"text": "*" + title + "*\n" + body}, nil)
	case "http", "https":
		switch {
		case strings.Contains(u.Host, "chat.googleapis.com"):
			return postJSON(target, map[string]string{"text": "*" + title + "*\n" + body}, nil)
		case strings.Contains(u.Host, "discord"):
			return postJSON(target, map[string]string{"content": "**" + title + "**\n" + body}, nil)
		case strings.Contains(u.Host, "slack.com"):
			return postJSON(target, map[string]string{"text": "*" + title + "*\n" + body}, nil)
		default:
			return postJSON(target, map[string]any{"title": title, "body": body, "ts": time.Now().Unix()}, nil)
		}
	case "webhook+http", "webhook+https":
		u.Scheme = strings.TrimPrefix(u.Scheme, "webhook+")
		return postJSON(u.String(), map[string]any{"title": title, "body": body, "ts": time.Now().Unix()}, nil)
	case "ntfy", "ntfy+http", "ntfys":
		scheme := "https"
		if u.Scheme == "ntfy+http" {
			scheme = "http"
		}
		req, _ := http.NewRequest("POST", scheme+"://"+u.Host+u.Path, strings.NewReader(body))
		req.Header.Set("Title", title)
		req.Header.Set("Tags", "satellite_antenna")
		if u.User != nil {
			p, _ := u.User.Password()
			req.SetBasicAuth(u.User.Username(), p)
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	case "gotify":
		tok := strings.Trim(u.Path, "/")
		return postJSON("https://"+u.Host+"/message?token="+url.QueryEscape(tok),
			map[string]any{"title": title, "message": body, "priority": 5}, nil)
	case "pushover":
		form := url.Values{"token": {u.Host}, "user": {u.User.Username()}, "title": {title}, "message": {body}}
		resp, err := client.PostForm("https://api.pushover.net/1/messages.json", form)
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	case "smtp":
		q := u.Query()
		pass, _ := u.User.Password()
		from := q.Get("from")
		if from == "" {
			from = u.User.Username()
		}
		to := strings.Split(q.Get("to"), ",")
		msg := "From: " + from + "\r\nTo: " + strings.Join(to, ",") + "\r\nSubject: " + title +
			"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body + "\r\n"
		host := u.Hostname()
		var auth smtp.Auth
		if u.User != nil {
			auth = smtp.PlainAuth("", u.User.Username(), pass, host)
		}
		return smtp.SendMail(u.Host, auth, from, to, []byte(msg))
	}
	return fmt.Errorf("unsupported alert URL scheme %q", u.Scheme)
}
