package main

import (
	"fmt"
	"log"
	"net/http"
)

func health(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, "Remote Camera Vault is running")
}

func main() {
	http.HandleFunc("/health", health)

	log.Println("Remote Camera Vault started on :8080")

	log.Fatal(http.ListenAndServe(":8080", nil))
}