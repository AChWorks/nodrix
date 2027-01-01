package main

import (
	"strings"
	"sync"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// Only a known country name or explicit ISO code supplies the flag. Do not
// guess geography from a hostname, a peer, free-form prose or an IP.
type panelCountry struct{ Code, English, Persian string }

var panelCountries = sync.OnceValue(func() map[string]panelCountry {
	en, fa := display.Regions(language.English), display.Regions(language.Persian)
	index := map[string]panelCountry{}
	for _, r := range language.Supported.Regions() {
		if !r.IsCountry() || r.IsPrivateUse() || len(r.String()) != 2 {
			continue
		}
		c := panelCountry{r.String(), en.Name(r), fa.Name(r)}
		for _, key := range []string{c.Code, c.English, c.Persian} {
			if key != "" {
				index[strings.ToLower(key)] = c
			}
		}
	}
	return index
})

func knownPanelCountry(labels map[string]string) panelCountry {
	countries := panelCountries()
	for _, key := range []string{"country_code", "country"} {
		if v := strings.TrimSpace(labels[key]); v != "" {
			return countries[strings.ToLower(v)]
		}
	}
	// In a location such as "Frankfurt, Germany" require a full name.
	// Region abbreviations like CA are ambiguous outside an explicit field.
	var match panelCountry
	for _, part := range strings.FieldsFunc(labels["location"], func(r rune) bool { return r == ',' || r == '،' }) {
		key := strings.ToLower(strings.TrimSpace(part))
		if c, ok := countries[key]; ok && len(key) > 2 {
			if match.Code != "" && match != c {
				return panelCountry{}
			}
			match = c
		}
	}
	return match
}
