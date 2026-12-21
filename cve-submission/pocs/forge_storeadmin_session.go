// forge_storeadmin_session.go — PoC helper for OA-RAG-01 verification.
//
// Writes a Beego file-provider session containing an auth.Claims whose User
// has the given Casdoor Type/Tag, simulating a session that Casdoor SSO would
// have issued. This lets the E2E harness exercise the store-admin code path
// without standing up a full Casdoor instance.
//
// This is a TEST HARNESS, not a vulnerability: it requires write access to the
// server's session directory (./tmp), which an attacker would not have. Its
// only purpose is to prove that IF a store-admin session exists (the normal
// Casdoor deployment case), the vulnerable endpoints are reachable.
//
// Usage (run from inside the openagent checkout so module deps resolve):
//
//	go run ./zz_forge_tmp <session-save-dir> <type> <name>
//
// e.g.  go run ./zz_forge_tmp /path/to/work/tmp chat-admin teacher1
//       go run ./zz_forge_tmp /path/to/work/tmp normal-user student1
//
// Prints the session ID to stdout; use it as the openagent_session_id cookie.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/beego/beego/session"
	"github.com/the-open-agent/openagent/auth"
)

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: forge <session-save-dir> <user-type> <name>")
		os.Exit(2)
	}
	savePath, userType, name := os.Args[1], os.Args[2], os.Args[3]

	claims := auth.Claims{}
	claims.User = auth.User{
		Owner:       "built-in-org",
		Name:        name,
		Id:          name,
		DisplayName: "E2E " + name,
		Type:        userType, // "chat-admin" or "教师"/"家长" tag => store-admin
		IsAdmin:     false,    // deliberately NOT global admin
	}

	// NOTE: no "userAgent" key — routers.checkSessionBinding deletes the
	// session user when the stored UA differs from the request UA; omitting it
	// skips that check (same as sessions created before the binding existed).
	values := map[interface{}]interface{}{
		"user": claims,
	}

	b, err := session.EncodeGob(values)
	if err != nil {
		panic(err)
	}

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	sid := hex.EncodeToString(raw)

	dir := filepath.Join(savePath, sid[:1], sid[1:2])
	if err := os.MkdirAll(dir, 0o777); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, sid), b, 0o666); err != nil {
		panic(err)
	}
	fmt.Println(sid)
}
