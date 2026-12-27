// The same work as ../bench.bx, with github.com/golang-jwt/jwt.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Session struct {
	User  int      `json:"user"`
	Name  string   `json:"name"`
	City  string   `json:"city"`
	Roles []string `json:"roles"`
	jwt.RegisteredClaims
}

func timed(name string, work func()) {
	for n := 1; ; n *= 2 {
		start := time.Now()
		for range n {
			work()
		}
		if d := time.Since(start); d > 250*time.Millisecond {
			fmt.Printf("%s %.2f\n", name, float64(d.Nanoseconds())/float64(n)/1000)
			return
		}
	}
}

func main() {
	secret := make([]byte, 32)
	rand.Read(secret)
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPublic, ed, _ := ed25519.GenerateKey(rand.Reader)

	for _, k := range []struct {
		method          jwt.SigningMethod
		private, public any
	}{
		{jwt.SigningMethodHS256, secret, secret},
		{jwt.SigningMethodRS256, r, &r.PublicKey},
		{jwt.SigningMethodES256, e, &e.PublicKey},
		{jwt.SigningMethodEdDSA, ed, edPublic},
	} {
		sign := func() string {
			now := time.Now()
			t := jwt.NewWithClaims(k.method, Session{42, "Ana Tremblay", "Montreal", []string{"clerk", "admin"}, jwt.RegisteredClaims{
				Issuer: "https://shop.example", Audience: jwt.ClaimStrings{"shop"},
				IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(900 * time.Second))}})
			t.Header["kid"] = "2027"
			text, err := t.SignedString(k.private)
			if err != nil {
				panic(err)
			}
			return text
		}
		token := sign()
		timed(k.method.Alg()+"-sign", func() { sign() })

		p := jwt.NewParser(jwt.WithValidMethods([]string{k.method.Alg()}), jwt.WithExpirationRequired(), jwt.WithLeeway(time.Minute),
			jwt.WithIssuer("https://shop.example"), jwt.WithAudience("shop"), jwt.WithIssuedAt(), jwt.WithStrictDecoding())
		timed(k.method.Alg()+"-check", func() {
			var s Session
			if _, err := p.ParseWithClaims(token, &s, func(*jwt.Token) (any, error) { return k.public, nil }); err != nil {
				panic(err)
			}
		})
	}
}
