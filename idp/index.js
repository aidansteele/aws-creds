// Lambda Web Functions only offer a Node.js runtime, so replace this Node
// process with our Go server. See https://awsteele.com/blog/2026/10/12/go-on-lambda-web-functions-via-execve.html
process.execve("/var/task/idp", ["/var/task/idp"], process.env);
