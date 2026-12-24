package cloudauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/cloudtoken"
	"github.com/stowhouse/stowhouse/internal/config"
)

// ecrSource calls ECR's GetAuthorizationToken, signed with the AWS
// credentials of the block's source. The token it returns is good for 12
// hours and for every registry the principal may use.
type ecrSource struct {
	client *http.Client
	aws    blob.CredentialsProvider
	region string
	url    string
	now    func() time.Time
}

const ecrTarget = "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken"

func newECR(o Options, c *config.AWSECRCredentials) (*ecrSource, error) {
	reg, err := config.ParseECRURL(o.URL)
	if err != nil {
		return nil, err
	}
	id, secret, session := c.KeyEnvs()
	aws, err := blob.AWSCredentials{
		Service: "aws", Setting: "upstream.credentials.aws_ecr", Region: reg.Region, Source: c.Source,
		WebIdentity: c.WebIdentity, PodIdentity: c.PodIdentity, InstanceMetadata: c.InstanceMetadata,
		AccessKeyIDEnv: id, SecretAccessKeyEnv: secret, SessionTokenEnv: session,
		STSClient: o.Client, OnError: warnSurvived(o.Repo),
	}.Provider(o.Getenv)
	if err != nil {
		return nil, fmt.Errorf("aws_ecr: %w", err)
	}
	s := &ecrSource{client: o.Client, aws: aws, region: reg.Region, now: o.Now}
	if s.now == nil {
		s.now = time.Now
	}
	switch {
	case reg.FIPS:
		s.url = "https://ecr-fips." + reg.Region + ".amazonaws.com/"
	case reg.China:
		s.url = "https://api.ecr." + reg.Region + ".amazonaws.com.cn/"
	default:
		s.url = "https://api.ecr." + reg.Region + ".amazonaws.com/"
	}
	return s, nil
}

func (s *ecrSource) registry() string { return "ecr" }

func (s *ecrSource) fetch(ctx context.Context) (Credential, time.Time, error) {
	creds, err := s.aws.Retrieve(ctx)
	if err != nil {
		return Credential{}, time.Time{}, err
	}
	const body = "{}"
	status, b, err := cloudtoken.Post(ctx, s.client, s.url, "application/x-amz-json-1.1", body, func(req *http.Request) {
		req.Header.Set("X-Amz-Target", ecrTarget)
		sum := sha256.Sum256([]byte(body))
		blob.SignV4(req, hex.EncodeToString(sum[:]), s.region, "ecr", creds, s.now())
	})
	if err != nil {
		return Credential{}, time.Time{}, fmt.Errorf("GetAuthorizationToken: %w", err)
	}
	if status != http.StatusOK {
		var e struct {
			Type string `json:"__type"`
		}
		_ = json.Unmarshal(b, &e)
		_, code, found := strings.Cut(e.Type, "#")
		if !found {
			code = e.Type
		}
		err := cloudtoken.StatusError("GetAuthorizationToken", status, code)
		if code == "AccessDeniedException" {
			err = fmt.Errorf("%w (the AWS identity needs ecr:GetAuthorizationToken)", err)
		}
		return Credential{}, time.Time{}, err
	}
	var out struct {
		Data []struct {
			Token     string  `json:"authorizationToken"`
			ExpiresAt float64 `json:"expiresAt"`
		} `json:"authorizationData"`
	}
	if json.Unmarshal(b, &out) != nil || len(out.Data) == 0 {
		return Credential{}, time.Time{}, errors.New("GetAuthorizationToken: the response is not the expected JSON")
	}
	d := out.Data[0]
	raw, err := base64.StdEncoding.DecodeString(d.Token)
	user, pass, ok := strings.Cut(string(raw), ":")
	if err != nil || !ok || user != "AWS" {
		return Credential{}, time.Time{}, errors.New("GetAuthorizationToken: the response holds no authorization token")
	}
	var expires time.Time
	if d.ExpiresAt > 0 && d.ExpiresAt < 1e11 { // epoch seconds
		expires = time.Unix(int64(d.ExpiresAt), 0)
	}
	return Credential{Username: user, Password: pass}, expires, nil
}
