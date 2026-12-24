package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// MailServer says how to send email. The password is kept with the other
// secrets.
type MailServer struct {
	Server   string   `json:"server"`
	Port     int      `json:"port"`
	Security string   `json:"security"` // tls, starttls or none
	User     string   `json:"user"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

const mailTime = 30 * time.Second

var mailRoots *x509.CertPool // nil: the system's; tests add their own

func validEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && !hasControl(s, false)
}

func (m *MailServer) normalize() error {
	m.Server, m.User, m.From = strings.TrimSpace(m.Server), strings.TrimSpace(m.User), strings.TrimSpace(m.From)
	m.To = cleanList(m.To, false)
	if m.Security == "" {
		m.Security = "tls"
	}
	if m.Security != "tls" && m.Security != "starttls" && m.Security != "none" {
		return bad("Choose how the connection is encrypted")
	}
	if m.Port == 0 {
		m.Port = map[string]int{"tls": 465, "starttls": 587, "none": 25}[m.Security]
	}
	if m.Port < 1 || m.Port > 65535 {
		return bad("The mail server's port must be between 1 and 65535")
	}
	if m.Server != "" && !validHostname(m.Server) && net.ParseIP(m.Server) == nil {
		return bad("%q is not a valid mail server name", m.Server)
	}
	if hasControl(m.User, false) {
		return bad("That is not a valid user name")
	}
	if m.Security == "none" && m.User != "" {
		return bad("A password can't be sent without encryption. Choose TLS or STARTTLS, or leave the user name empty.")
	}
	for _, a := range append([]string{m.From}, m.To...) {
		if a != "" && !validEmail(a) {
			return bad("%q is not a valid email address", a)
		}
	}
	return nil
}

// complete reports what is still missing before email can be sent.
func (m *MailServer) complete(password string) error {
	switch {
	case m.Server == "":
		return bad("Enter the mail server")
	case m.From == "":
		return bad("Enter the address to send from")
	case len(m.To) == 0:
		return bad("Enter at least one address to send to")
	case m.User != "" && password == "":
		return bad("Enter the mail server's password")
	}
	return nil
}

func (m *MailServer) message(subject, text string, now time.Time) []byte {
	var b bytes.Buffer
	_, domain, _ := strings.Cut(m.From, "@")
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n",
		(&mail.Address{Name: "hadeck", Address: m.From}).String(), strings.Join(m.To, ", "),
		mime.QEncoding.Encode("utf-8", subject), now.Format(time.RFC1123Z), randomHex(16), domain)
	b.WriteString("MIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	q := quotedprintable.NewWriter(&b)
	q.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	q.Close()
	return b.Bytes()
}

func (m *MailServer) send(password, subject, text string) error {
	addr := net.JoinHostPort(m.Server, strconv.Itoa(m.Port))
	if err := m.deliver(addr, password, m.message(subject, text, time.Now())); err != nil {
		var ne net.Error
		var re tls.RecordHeaderError
		switch {
		case errors.As(err, &re):
			return fmt.Errorf("%s doesn't use TLS from the start of the connection; try STARTTLS", addr)
		case errors.As(err, &ne) && ne.Timeout():
			return fmt.Errorf("no answer from %s; check the port and the kind of encryption", addr)
		}
		return fmt.Errorf("the mail server %s: %w", addr, err)
	}
	return nil
}

func (m *MailServer) deliver(addr, password string, msg []byte) error {
	conn, err := net.DialTimeout("tcp", addr, mailTime/2)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(mailTime))
	secure := &tls.Config{ServerName: m.Server, RootCAs: mailRoots, MinVersion: tls.VersionTLS12}
	if m.Security == "tls" {
		t := tls.Client(conn, secure)
		if err := t.Handshake(); err != nil {
			return err
		}
		conn = t
	}
	c, err := smtp.NewClient(conn, m.Server)
	if err != nil {
		return err
	}
	if m.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("it doesn't offer STARTTLS")
		}
		if err := c.StartTLS(secure); err != nil {
			return err
		}
	}
	if m.User != "" {
		if err := c.Auth(smtp.PlainAuth("", m.User, password, m.Server)); err != nil {
			return fmt.Errorf("signing in failed: %w", err)
		}
	}
	if err := c.Mail(m.From); err != nil {
		return err
	}
	for _, to := range m.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	c.Quit() // the message is already accepted
	return nil
}
