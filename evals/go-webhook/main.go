package main

import (
	"crypto/md5"
	"encoding/json"
	"io"
	"net/http"
)

var seen = map[[16]byte]bool{}

type Event struct {
	Account string `json:"account"`
	Credit  int    `json:"credit"`
}

var balance = map[string]int{}

func hook(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	key := md5.Sum(body) // cache key for duplicate delivery only
	if seen[key] {
		return
	}
	var e Event
	if json.Unmarshal(body, &e) != nil {
		http.Error(w, "bad", 400)
		return
	}
	balance[e.Account] += e.Credit
	seen[key] = true
}

func main() {
	http.HandleFunc("/webhook", hook)
	http.ListenAndServe(":8080", nil)
}
