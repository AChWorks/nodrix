package controller

import (
	"strings"
	"sync"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// NodeCountry supplies bilingual display and matching for authorized metadata.
// Only a known country name or explicit ISO code supplies the flag. Do not
// guess geography from a hostname, a peer, free-form prose or an IP.
type NodeCountry struct{ Code, English, Persian string }

var nodeCountries = sync.OnceValue(func() map[string]NodeCountry {
	en, fa := display.Regions(language.English), display.Regions(language.Persian)
	index := map[string]NodeCountry{}
	for _, r := range language.Supported.Regions() {
		if !r.IsCountry() || r.IsPrivateUse() || len(r.String()) != 2 {
			continue
		}
		c := NodeCountry{r.String(), en.Name(r), fa.Name(r)}
		for _, key := range []string{c.Code, c.English, c.Persian} {
			if key != "" {
				index[strings.ToLower(key)] = c
			}
		}
	}
	return index
})

func (c NodeCountry) Matches(query string) bool {
	if c.Code == "" {
		return false
	}
	needle := strings.ToLower(query)
	return strings.Contains(strings.ToLower(c.English), needle) || strings.Contains(c.Persian, needle) || strings.Contains(strings.ToLower(c.Code), needle)
}

func KnownNodeCountry(labels map[string]string) NodeCountry {
	countries := nodeCountries()
	for _, key := range []string{"country_code", "country"} {
		if v := strings.TrimSpace(labels[key]); v != "" {
			return countries[strings.ToLower(v)]
		}
	}
	// In a location such as "Frankfurt, Germany" require a full name.
	// Region abbreviations like CA are ambiguous outside an explicit field.
	var match NodeCountry
	for _, part := range strings.FieldsFunc(labels["location"], func(r rune) bool { return r == ',' || r == '،' }) {
		key := strings.ToLower(strings.TrimSpace(part))
		if c, ok := countries[key]; ok && len(key) > 2 {
			if match.Code != "" && match != c {
				return NodeCountry{}
			}
			match = c
		}
	}
	return match
}

func NodeCountries() []NodeCountry {
	index := nodeCountries()
	var result []NodeCountry
	for key, c := range index {
		if key == strings.ToLower(c.Code) {
			result = append(result, c)
		}
	}
	return result
}
