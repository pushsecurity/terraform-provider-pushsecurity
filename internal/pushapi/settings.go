package pushapi

import (
	"context"
	"encoding/json"
	"errors"
)

// Settings is the tenant-wide settings document: which domains Push monitors
// as belonging to the organisation, and how Push banners and block pages look.
//
// There is exactly one per tenant. It cannot be created or deleted, only read
// and changed, and a change touches only the fields it names.
type Settings struct {
	// MonitoredDomains is stored lower-cased and without duplicates. Its order
	// carries no meaning: the console adds and removes entries one at a time.
	MonitoredDomains []string `json:"monitoredDomains"`
	// MonitorAllDomains is whether every domain is monitored, not only
	// MonitoredDomains. A new tenant starts with it on.
	MonitorAllDomains bool `json:"monitorAllDomains"`
	// Branding is nil only from an API that predates branding settings.
	Branding *Branding `json:"branding"`
}

// Branding is how Push banners and block pages look. Every setting the tenant
// has not changed reads as the Push default, so each one always has a value,
// except the help link's text and URL, which are null while the link is
// hidden.
type Branding struct {
	// LogoID identifies a custom logo, and is nil while banners show the Push
	// logo. The logo is uploaded separately, as an image.
	LogoID         *string `json:"logoId"`
	BorderColor    string  `json:"borderColor"`
	ButtonColor    string  `json:"buttonColor"`
	LinkColor      string  `json:"linkColor"`
	HelpLinkHidden bool    `json:"helpLinkHidden"`
	HelpLinkText   *string `json:"helpLinkText"`
	HelpLinkURL    *string `json:"helpLinkUrl"`
	Alignment      string  `json:"alignment"`
	Theme          string  `json:"theme"`
}

// BrandingUpdate names the branding settings a change sets; a nil field is
// left as the tenant has it, and at least one must be set.
type BrandingUpdate struct {
	BorderColor *string
	ButtonColor *string
	LinkColor   *string
	Alignment   *string
	Theme       *string
	// HelpLink sets the help link. The API takes its three fields together or
	// not at all, so they are one value here.
	HelpLink *HelpLinkUpdate
}

// HelpLinkUpdate is the whole help link. A nil Text or URL is sent as null,
// which shows the Push default, and both must be nil when Hidden is true.
type HelpLinkUpdate struct {
	Hidden bool
	Text   *string
	URL    *string
}

func (b BrandingUpdate) empty() bool {
	return b.BorderColor == nil && b.ButtonColor == nil && b.LinkColor == nil &&
		b.Alignment == nil && b.Theme == nil && b.HelpLink == nil
}

// MarshalJSON writes only the fields b sets, and the help link's text and URL
// as explicit nulls where they are nil: an omitted field is left unchanged,
// but a null one is reset to the Push default.
func (b BrandingUpdate) MarshalJSON() ([]byte, error) {
	out := map[string]any{}
	set := func(name string, v *string) {
		if v != nil {
			out[name] = *v
		}
	}
	set("borderColor", b.BorderColor)
	set("buttonColor", b.ButtonColor)
	set("linkColor", b.LinkColor)
	set("alignment", b.Alignment)
	set("theme", b.Theme)
	if h := b.HelpLink; h != nil {
		out["helpLinkHidden"] = h.Hidden
		out["helpLinkText"] = h.Text
		out["helpLinkUrl"] = h.URL
	}
	return json.Marshal(out)
}

// SettingsUpdate names the fields a change sets. A nil field is left as the
// tenant has it, and at least one must be set.
type SettingsUpdate struct {
	// MonitoredDomains replaces the whole list; a pointer to an empty slice
	// clears it. It is more than a list: adding a domain marks the accounts
	// Push already holds on it as the organisation's, and removing one unmarks
	// them.
	MonitoredDomains  *[]string       `json:"monitoredDomains,omitempty"`
	MonitorAllDomains *bool           `json:"monitorAllDomains,omitempty"`
	Branding          *BrandingUpdate `json:"branding,omitempty"`
}

// MaxMonitoredDomains is the most entries MonitoredDomains can hold.
const MaxMonitoredDomains = 100

const settingsPath = "/v1/settings"

// GetSettings reads the tenant's settings.
func (c *Client) GetSettings(ctx context.Context) (*Settings, error) {
	var out Settings
	if err := c.get(ctx, settingsPath, &out); err != nil {
		return nil, err
	}
	if out.MonitoredDomains == nil {
		out.MonitoredDomains = []string{}
	}
	return &out, nil
}

// UpdateSettings changes the fields u names and returns the settings as
// stored afterwards.
func (c *Client) UpdateSettings(ctx context.Context, u SettingsUpdate) (*Settings, error) {
	if u.MonitoredDomains == nil && u.MonitorAllDomains == nil && u.Branding == nil {
		return nil, errors.New("a settings update must set at least one field")
	}
	if u.Branding != nil && u.Branding.empty() {
		return nil, errors.New("a branding update must set at least one setting")
	}
	// The API refuses null for the list, so an empty one has to go as [].
	if u.MonitoredDomains != nil && *u.MonitoredDomains == nil {
		u.MonitoredDomains = &[]string{}
	}

	var out Settings
	if err := c.patch(ctx, settingsPath, u, &out); err != nil {
		return nil, err
	}
	if out.MonitoredDomains == nil {
		out.MonitoredDomains = []string{}
	}
	return &out, nil
}
