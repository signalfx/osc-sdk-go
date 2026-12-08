package osc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsv4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

func signOutscaleRequest(ctx context.Context, req *http.Request, auth AWSv4, payload []byte, signingTime time.Time) error {
	creds := aws.Credentials{AccessKeyID: auth.AccessKey, SecretAccessKey: auth.SecretKey}
	if !creds.HasKeys() {
		return errors.New("AWS Signature v4 authentication requires an access key and secret key")
	}
	hash := sha256.Sum256(payload)
	// The original signer omitted Content-Length from the signed headers.
	contentLength := req.ContentLength
	req.ContentLength = 0
	defer func() { req.ContentLength = contentLength }()
	return awsv4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(hash[:]), "oapi", "eu-west-2", signingTime)
}
