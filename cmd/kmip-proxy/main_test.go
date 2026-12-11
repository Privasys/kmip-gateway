// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package main

import "testing"

func TestAddedServersOnlyTakeHTTPS(t *testing.T) {
	var a addedServers
	if err := a.Set("https://as.example.org/verify|tok"); err != nil {
		t.Fatal(err)
	}
	if len(a) != 1 || a[0].endpoint != "https://as.example.org/verify" || a[0].token != "tok" {
		t.Fatalf("got %+v", a)
	}
	for _, bad := range []string{"", "http://as.example.org/verify", "as.example.org", "https://"} {
		if err := a.Set(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestConnectRefusesWithoutAServer(t *testing.T) {
	v := &verifier{host: "127.0.0.1"}
	if _, err := v.connect(); err == nil {
		t.Fatal("connected without an attestation server")
	}
}
