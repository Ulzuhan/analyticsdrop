package handlers

import (
	_ "embed"
	"net/http"
	"strings"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
)

// The KaiCorp Labs chrome: the app switcher in the header and the family
// links in the footer, with LinkUp's markup and classes. They show only when
// KAICORP_FOOTER_LINKS is set. There is no script: the switcher is a native
// popover, and the browser reports its expanded state to assistive tech.

//go:embed assets/kaicorp-mark.png
var kaicorpMark []byte

type kcTool struct {
	name, url, desc string
}

// kcTools is the family in LinkUp's order, with AnalyticsDrop last.
var kcTools = []kcTool{
	{"TabUp", "https://tabup.kaicorplabs.com", "Shared expenses"},
	{"QR-Forge", "https://qr.kaicorplabs.com", "Dynamic QR codes"},
	{"DocDrop", "https://docdrop.kaicorplabs.com", "Encrypted file drops"},
	{"SecretDrop", "https://secret.kaicorplabs.com", "One-time secrets"},
	{"Pixelforge", "https://pixel.kaicorplabs.com", "Image tools"},
	{"LinkUp", "https://link.kaicorplabs.com", "Privacy short links"},
	{"TripPanel", "https://trippanel.kaicorplabs.com", "Group travel itineraries"},
	{"AnalyticsDrop", "", "Cookieless analytics"},
}

const (
	kcAccountURL = "https://account.kaicorplabs.com/"
	kcHomeURL    = "https://kaicorplabs.com/"
	kcPrivacyURL = "https://kaicorplabs.com/privacy/"
	appsIcon     = `<svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">` +
		`<rect x="4" y="4" width="4" height="4" rx="1" fill="currentColor"/><rect x="10" y="4" width="4" height="4" rx="1" fill="currentColor"/><rect x="16" y="4" width="4" height="4" rx="1" fill="currentColor"/>` +
		`<rect x="4" y="10" width="4" height="4" rx="1" fill="currentColor"/><rect x="10" y="10" width="4" height="4" rx="1" fill="currentColor"/><rect x="16" y="10" width="4" height="4" rx="1" fill="currentColor"/>` +
		`<rect x="4" y="16" width="4" height="4" rx="1" fill="currentColor"/><rect x="10" y="16" width="4" height="4" rx="1" fill="currentColor"/><rect x="16" y="16" width="4" height="4" rx="1" fill="currentColor"/></svg>`
)

// chromeCSS is shared by every page: colour tokens for light and dark, the
// header bar, the switcher (LinkUp's rules) and the footer.
const chromeCSS = `:root{color-scheme:light dark;--line:#e5e7eb;--line-2:#d1d5db;--bg-2:#fff;--bg-3:#f3f4f6;--text:#222;--text-2:#555;--text-3:#6b7280;--accent:#2563eb;--accent-soft:rgba(37,99,235,.1);--font-mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}` +
	`@media(prefers-color-scheme:dark){:root{--line:#333;--line-2:#444;--bg-2:#1b1b1b;--bg-3:#262626;--text:#e0e0e0;--text-2:#aaa;--text-3:#8f8f8f;--accent:#60a5fa;--accent-soft:rgba(96,165,250,.14)}}` +
	`.hdr{display:flex;align-items:center;gap:.75rem;flex-wrap:wrap;margin-bottom:1.5rem;padding-bottom:.85rem;border-bottom:1px solid var(--line)}` +
	`.brand{font-weight:600;color:var(--text);text-decoration:none}.hdr h1.brand{margin:0;font-size:1.5rem}` +
	`.hdr-actions{margin-left:auto;display:flex;align-items:center;gap:.75rem;flex-wrap:wrap;font-size:.9rem}` +
	`.hdr-actions a{color:var(--text-2)}` +
	`.kc-switcher-btn{display:inline-grid;place-items:center;inline-size:2.25rem;block-size:2.25rem;padding:0;border:1px solid var(--line);border-radius:8px;background:transparent;color:var(--text-2);cursor:pointer;flex:none}` +
	`.kc-switcher-btn:hover,.hdr:has(#kc-app-switcher:popover-open) .kc-switcher-btn{color:var(--text);background:var(--bg-3);border-color:var(--line-2)}` +
	`.kc-switcher-btn:focus-visible{outline:2px solid var(--accent);outline-offset:2px}` +
	`.kc-switcher-panel[popover]{inline-size:min(19rem,calc(100dvw - 2rem));max-inline-size:calc(100dvw - 2rem);max-block-size:calc(100dvh - 6rem);overflow:auto;padding:.75rem;border:1px solid var(--line-2);border-radius:12px;background:var(--bg-2);color:var(--text);box-shadow:0 22px 50px -30px rgba(0,0,0,.45)}` +
	`@supports (position-area:block-end){.kc-switcher-panel[popover]{inset:auto;margin:0;margin-block-start:.5rem;position-area:block-end span-inline-end;position-try-fallbacks:flip-block,flip-inline,flip-block flip-inline;height:auto}}` +
	`@supports not (position-area:block-end){.kc-switcher-panel[popover]{position:fixed;inset:auto;inset-block-start:4.25rem;inset-inline-start:1rem;margin:0}}` +
	`@media (prefers-reduced-motion:no-preference){.kc-switcher-panel[popover]{opacity:0;translate:0 -4px;transition:opacity 140ms ease,translate 140ms ease,display 140ms,overlay 140ms;transition-behavior:allow-discrete}` +
	`.kc-switcher-panel[popover]:popover-open{opacity:1;translate:0 0;@starting-style{opacity:0;translate:0 -4px}}}` +
	`.kc-switcher-title{margin:0 0 .5rem;padding-inline:.5rem;font-family:var(--font-mono);font-size:.6875rem;font-weight:500;letter-spacing:.1em;text-transform:uppercase;color:var(--text-3)}` +
	`.kc-switcher-list{list-style:none;margin:0;padding:0;display:grid;gap:.2rem}` +
	`.kc-switcher-link{display:flex;align-items:center;justify-content:space-between;gap:.75rem;padding:.45rem .55rem;border-radius:8px;border-inline-start:2px solid transparent;color:var(--text);text-decoration:none;font-size:.875rem;font-weight:500}` +
	`.kc-switcher-link:hover{background:var(--bg-3)}` +
	`.kc-switcher-link:focus-visible{outline:2px solid var(--accent);outline-offset:1px}` +
	`.kc-switcher-link[aria-current="page"]{background:var(--accent-soft);border-inline-start-color:var(--accent);font-weight:600}` +
	`.kc-switcher-meta{display:grid;gap:.05rem;min-width:0}` +
	`.kc-switcher-desc{font-size:.75rem;font-weight:400;color:var(--text-3)}` +
	`.kc-switcher-badge{font-family:var(--font-mono);font-size:.6875rem;padding:.1rem .4rem;border-radius:999px;border:1px solid var(--line-2);color:var(--text-2);flex:none}` +
	`.kc-switcher-sep{margin:.55rem 0;border:0;border-top:1px solid var(--line)}` +
	`.kc-switcher-foot{display:grid;gap:.15rem}` +
	`.ftr{margin-top:2.5rem;padding-top:1rem;border-top:1px solid var(--line);font-size:.8rem;color:var(--text-2)}` +
	`.ftr-inner{display:flex;flex-direction:column;align-items:center;gap:.75rem;text-align:center}` +
	`.ftr a{color:var(--text-2);text-decoration:none}.ftr a:hover{color:var(--text);text-decoration:underline}` +
	`.ftr a:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:2px}` +
	`.ftr-by{display:inline-flex;align-items:center;gap:.5rem;flex:none;white-space:nowrap}.ftr-by img{width:18px;height:18px;border-radius:4px}.ftr-by strong{font-weight:600;color:var(--text)}` +
	`.ftr-nav{display:flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:.35rem 1rem}` +
	`@media (min-width:640px){.ftr-inner{flex-direction:row;justify-content:space-between;text-align:left}.ftr-nav{justify-content:flex-end}}` +
	`.ftr-current{color:var(--text);font-weight:600;text-decoration:underline;text-decoration-thickness:2px;text-underline-offset:4px}` +
	`.ftr-sep{color:var(--line-2);user-select:none}` +
	`.page-links{display:flex;gap:1rem;flex-wrap:wrap;margin-top:2.5rem;font-size:.85rem}.page-links a{color:var(--text-2)}`

// writeHeader opens the page with the switcher when the family chrome is on,
// the brand (HTML the page gives: its heading or a link home) and the page's
// own actions on the right. sso adds ?sso=1 to the other tools so they open
// signed in.
func (h *Handler) writeHeader(b *strings.Builder, sso bool, brand, actions string) {
	b.WriteString(`<header class="hdr">`)
	if h.cfg.FooterLinks {
		b.WriteString(`<button type="button" class="kc-switcher-btn" popovertarget="kc-app-switcher" popovertargetaction="toggle" aria-controls="kc-app-switcher" aria-label="KaiCorp Labs apps" title="KaiCorp Labs apps">` + appsIcon + `</button>`)
		b.WriteString(`<nav id="kc-app-switcher" class="kc-switcher-panel" popover="auto" aria-label="KaiCorp Labs apps"><p class="kc-switcher-title">KaiCorp Labs</p><ul class="kc-switcher-list">`)
		for _, t := range kcTools {
			if t.url == "" {
				b.WriteString(`<li><a href="/" class="kc-switcher-link" aria-current="page"><span class="kc-switcher-meta"><span>` + t.name + `</span><span class="kc-switcher-desc">` + t.desc + `</span></span><span class="kc-switcher-badge">Current</span></a></li>`)
				continue
			}
			href := t.url
			if sso {
				href += "/?sso=1"
			}
			b.WriteString(`<li><a href="` + href + `" class="kc-switcher-link"><span class="kc-switcher-meta"><span>` + t.name + `</span><span class="kc-switcher-desc">` + t.desc + `</span></span></a></li>`)
		}
		b.WriteString(`</ul><hr class="kc-switcher-sep"><div class="kc-switcher-foot">` +
			`<a href="` + kcAccountURL + `" class="kc-switcher-link">Your account</a>` +
			`<a href="` + kcHomeURL + `" class="kc-switcher-link">kaicorplabs.com</a></div></nav>`)
	}
	b.WriteString(brand)
	if actions != "" {
		b.WriteString(`<div class="hdr-actions">` + actions + `</div>`)
	}
	b.WriteString(`</header>`)
}

// writeFooter closes the page with the KaiCorp Labs credit and, when the
// family chrome is on, the other tools with AnalyticsDrop marked as current.
func (h *Handler) writeFooter(b *strings.Builder) {
	b.WriteString(`<footer class="ftr"><div class="ftr-inner">` +
		`<a href="` + kcHomeURL + `" class="ftr-by"><img src="/static/kaicorp-mark.png" alt="" width="18" height="18"><span>Built by <strong>KaiCorp Labs</strong></span></a>`)
	if h.cfg.FooterLinks {
		b.WriteString(`<nav class="ftr-nav" aria-label="KaiCorp Labs services">`)
		for _, t := range kcTools {
			if t.url == "" {
				b.WriteString(`<span class="ftr-current" aria-current="page">` + t.name + `</span>`)
				continue
			}
			b.WriteString(`<a href="` + t.url + `">` + t.name + `</a>`)
		}
		b.WriteString(`<span class="ftr-sep" aria-hidden="true">·</span>` +
			`<a href="` + kcAccountURL + `">Account</a><a href="` + kcPrivacyURL + `">Privacy</a></nav>`)
	}
	b.WriteString(`</div></footer>`)
}

// hasSessionCookie says whether the browser carries a session, without
// checking it against the provider: enough to ask the other tools for SSO,
// and cheap enough for every visit to the public page.
func hasSessionCookie(r *http.Request) bool {
	c, err := r.Cookie(auth.SessionCookieName)
	return err == nil && c.Value != ""
}

func (h *Handler) kaicorpMark(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(kaicorpMark)
	}
}
