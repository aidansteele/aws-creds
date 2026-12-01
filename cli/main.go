// Command agent-creds vends AWS credentials to the AWS CLI and SDKs (as a
// credential_process), and tells the IdP whether an AI agent asked for them.
//
// It's macOS-only: it keeps its keys in the Secure Enclave and uses App Attest
// to prove it's a genuine copy. It reaches those frameworks through purego
// rather than cgo, so the build needs no Apple SDK and the same source always
// produces the same binary. See build.sh.
package main

import (
	"flag"
	"log"
	"os"
	"path/filepath"
)

const usage = `usage:
  agent-creds enrol [-user NAME]              print an enrolment request for an admin to approve
  agent-creds complete-enrolment CERT.pem     save the certificate the admin issued
  agent-creds credential-process -idp URL -role-arn ARN`

// Where agent-creds keeps its key handles, certificate and credential cache.
var home = filepath.Join(os.Getenv("HOME"), ".agent-creds")

func main() {
	log.SetFlags(0)
	log.SetPrefix("agent-creds: ")
	if len(os.Args) < 2 {
		log.Fatal(usage)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	user := fs.String("user", os.Getenv("USER"), "the engineer's user name")
	idp := fs.String("idp", "", "the IdP's URL")
	roleArn := fs.String("role-arn", "", "the role to assume")
	fs.Parse(os.Args[2:])

	// Errors panic (see must), and end up here.
	defer func() {
		if r := recover(); r != nil {
			log.Fatal(r)
		}
	}()
	switch {
	case os.Args[1] == "enrol":
		enrol(*user)
	case os.Args[1] == "complete-enrolment" && fs.NArg() == 1:
		completeEnrolment(fs.Arg(0))
	case os.Args[1] == "credential-process" && *idp != "" && *roleArn != "":
		credentialProcess(*idp, *roleArn)
	default:
		log.Fatal(usage)
	}
}

func must[T any](v T, err error) T {
	check(err)
	return v
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
