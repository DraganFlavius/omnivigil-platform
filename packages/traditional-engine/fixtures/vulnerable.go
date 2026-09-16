package main

import (
	"fmt"
	"net/http"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	http.Get(r.URL.Query().Get("url"))
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
	exec.Command(r.FormValue("bin")).Run()
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE id=%s", r.FormValue("id")))
}
