package main

import "testing"

func TestPanelMessageCatalogUnique(t *testing.T) {
	seen := make(map[string]int)
	for i, catalog := range panelMessageCatalogs {
		for key, value := range catalog {
			if previous, ok := seen[key]; ok {
				t.Errorf("message %q appears in catalogs %d and %d", key, previous, i)
			}
			seen[key] = i
			for lang, want := range map[string]string{"en": value[0], "fa": value[1]} {
				if got := panelText(lang, key); got != want {
					t.Errorf("%s message %q does not resolve to its catalog value", lang, key)
				}
			}
		}
	}
	if got := panelText("en", "unrecognized-native-value"); got != "unrecognized-native-value" {
		t.Fatal("native value fallback changed")
	}
}
