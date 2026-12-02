package mailapp

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/allisonhere/tidemail/internal/config"
	"github.com/allisonhere/tidemail/internal/db"
	"github.com/allisonhere/tidemail/internal/smtp"
)

var pngBytes = []byte("\x89PNG\r\n\x1a\nfake-logo")

func sigWithLogo(t *testing.T, imgSrc string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "logo.png"), pngBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sig := filepath.Join(dir, "sig.html")
	html := `<div><b>Alice</b></div><div><img src="` + imgSrc + `" alt="Logo" width="96"/></div><div><img src="https://example.com/remote.png"/></div>`
	if err := os.WriteFile(sig, []byte(html), 0o600); err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestSignatureLocalImageIsEmbedded(t *testing.T) {
	a := config.AccountConfig{User: "sender@example.com", Signature: "Alice", SignatureHTMLFile: sigWithLogo(t, "logo.png")}
	for name, prepare := range map[string]func() (smtp.OutgoingMessage, error){
		"marker": func() (smtp.OutgoingMessage, error) {
			return PrepareCompose(a, db.Draft{To: "r@example.com", BodyText: "Hi\n\n⁂\n"})
		},
		"explicit": func() (smtp.OutgoingMessage, error) {
			return Prepare(a, db.Draft{To: "r@example.com", BodyText: "Hi"}, true)
		},
	} {
		t.Run(name, func(t *testing.T) {
			msg, err := prepare()
			if err != nil {
				t.Fatal(err)
			}
			if len(msg.Inline) != 1 || !bytes.Equal(msg.Inline[0].Data, pngBytes) || msg.Inline[0].ContentType != "image/png" {
				t.Fatalf("inline = %+v", msg.Inline)
			}
			cid := msg.Inline[0].ContentID
			if !strings.Contains(msg.HTMLBody, `src="cid:`+cid+`"`) || strings.Contains(msg.HTMLBody, `src="logo.png"`) {
				t.Fatalf("html does not reference cid: %s", msg.HTMLBody)
			}
			if !strings.Contains(msg.HTMLBody, "https://example.com/remote.png") {
				t.Fatalf("remote image changed: %s", msg.HTMLBody)
			}
			assertRelatedMIME(t, a, msg, cid)
		})
	}
}

func TestSignatureImagesOnlyWithSignature(t *testing.T) {
	a := config.AccountConfig{User: "sender@example.com", Signature: "Alice", SignatureHTMLFile: sigWithLogo(t, "logo.png")}
	m, err := PrepareCompose(a, db.Draft{To: "r@example.com", BodyText: "Hi, no marker"})
	if err != nil || len(m.Inline) != 0 {
		t.Fatalf("unsigned compose: inline=%d err=%v", len(m.Inline), err)
	}
	m, err = Prepare(a, db.Draft{To: "r@example.com", BodyText: "Hi"}, false)
	if err != nil || len(m.Inline) != 0 {
		t.Fatalf("--no-signature: inline=%d err=%v", len(m.Inline), err)
	}
}

func TestSignatureImageProblemsRefuse(t *testing.T) {
	missing := sigWithLogo(t, "nope.png")
	if err := CheckSignatureHTMLFile(missing); err == nil || !strings.Contains(SignatureHTMLReason(err), "not found") {
		t.Fatalf("missing image: %v", err)
	}
	a := config.AccountConfig{User: "sender@example.com", Signature: "Alice", SignatureHTMLFile: missing}
	if _, err := Prepare(a, db.Draft{To: "r@example.com", BodyText: "Hi"}, true); err == nil {
		t.Fatal("send with a missing signature image must fail")
	}
	bad := sigWithLogo(t, "sig.html")
	if err := CheckSignatureHTMLFile(bad); err == nil || !strings.Contains(SignatureHTMLReason(err), "not PNG") {
		t.Fatalf("non-image: %v", err)
	}
	if err := CheckSignatureHTMLFile(sigWithLogo(t, "logo.png")); err != nil {
		t.Fatal(err)
	}
}

func TestLocalImageSrc(t *testing.T) {
	for src, want := range map[string]bool{
		"logo.png": true, "./img/logo.png": true, "/abs/logo.png": true, "~/logo.png": true,
		"https://x/logo.png": false, "http://x": false, "cid:abc": false, "data:image/png;base64,AA": false, "//cdn/x.png": false, "": false,
	} {
		if got := localImageSrc(src); got != want {
			t.Errorf("localImageSrc(%q) = %v, want %v", src, got, want)
		}
	}
}

func assertRelatedMIME(t *testing.T, a config.AccountConfig, msg smtp.OutgoingMessage, cid string) {
	t.Helper()
	msg.Attachments = []smtp.Attachment{{Name: "invoice.pdf", Data: []byte("%PDF")}}
	msg.EnsureIdentity(msg.From)
	parsed, err := mail.ReadMessage(bytes.NewReader(smtp.BuildRaw(a, msg)))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	var walk func(ct string, r io.Reader)
	walk = func(ct string, r io.Reader) {
		mt, params, err := mime.ParseMediaType(ct)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(mt, "multipart/") {
			return
		}
		mr := multipart.NewReader(r, params["boundary"])
		for {
			p, err := mr.NextPart()
			if err == io.EOF {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if mt == "multipart/related" && p.Header.Get("Content-Id") == "<"+cid+">" {
				if !strings.HasPrefix(p.Header.Get("Content-Disposition"), "inline") {
					t.Fatalf("disposition = %q", p.Header.Get("Content-Disposition"))
				}
				found = true
			}
			walk(p.Header.Get("Content-Type"), p)
		}
	}
	walk(parsed.Header.Get("Content-Type"), parsed.Body)
	if !found {
		t.Fatal("inline image not inside multipart/related")
	}
}
