// go run .   (start the mock first: npm run mock)
package main

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"os"

	tangrath "github.com/nuttakulsv/tangrath-login/go"
)

func main() {
	client, err := tangrath.New(tangrath.Config{
		ClientID:     cmp.Or(os.Getenv("TANGRATH_CLIENT_ID"), "demo"),
		ClientSecret: cmp.Or(os.Getenv("TANGRATH_CLIENT_SECRET"), "demo"),
		RedirectURI:  cmp.Or(os.Getenv("TANGRATH_REDIRECT_URI"), "http://localhost:3000/callback"),
		Issuer:       cmp.Or(os.Getenv("TANGRATH_ISSUER"), "http://localhost:9800"),
	})
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		to, session := client.Login()
		b, _ := json.Marshal(session)
		// Once you are on https, add Secure: true and call the cookie __Host-tangrath so that no other site on your domain can set it.
		http.SetCookie(w, &http.Cookie{Name: "tangrath", Value: base64.RawURLEncoding.EncodeToString(b), Path: "/", MaxAge: 600, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, to, http.StatusFound)
	})

	http.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		var session tangrath.Session
		if c, err := r.Cookie("tangrath"); err == nil {
			b, _ := base64.RawURLEncoding.DecodeString(c.Value)
			_ = json.Unmarshal(b, &session) // an unreadable cookie leaves session empty, and Callback refuses it
		}
		http.SetCookie(w, &http.Cookie{Name: "tangrath", Path: "/", MaxAge: -1})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")

		user, _, err := client.Callback(r.Context(), r.URL.Query(), session)
		if err != nil {
			log.Print(err)
			w.WriteHeader(http.StatusBadRequest)
			msg := "เข้าสู่ระบบไม่สำเร็จ"
			if errors.Is(err, tangrath.ErrDenied) {
				msg = "คุณยกเลิกการเข้าสู่ระบบ"
			}
			if errors.Is(err, tangrath.ErrIAL) {
				msg = "บัญชีนี้ยังพิสูจน์ตัวตนไม่ถึงระดับที่ต้องใช้"
			}
			fmt.Fprintf(w, `<p>%s <a href="/login">ลองใหม่</a></p>`, msg)
			return
		}
		// Start your own login session for this user here.
		fmt.Fprintf(w, "<p>สวัสดี %s (%s)</p>", html.EscapeString(user.Name), tangrath.MaskCitizenID(user.CitizenID))
	})

	http.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<a href="/login">เข้าสู่ระบบด้วยทางรัฐ</a>`)
	})
	log.Print("http://localhost:3000")
	log.Fatal(http.ListenAndServe("localhost:3000", nil))
}
