// Command quickstart runs a localhost-only, multi-account passkey and security key demo.
package main

import (
	"errors"
	"log"
	"net/http"
	"time"
)

func main() {
	a, err := newApp()
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: "127.0.0.1:8443", Handler: a.routes(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute}
	log.Print("Open " + demoOrigin + " (accounts are lost on restart)")
	if err := server.ListenAndServeTLS(".local/certs/demo.pem", ".local/certs/demo-key.pem"); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
