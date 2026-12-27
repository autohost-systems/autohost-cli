// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package node

import (
	"autohost-cli/internal/adapters/agentconfig"
	"autohost-cli/internal/adapters/enrollapi"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// EnrollService handles node enrollment with the AutoHost cloud API.
type EnrollService struct{}

func (s *EnrollService) Link(api, token, name string) error {
	// Before the request: the token is single-use and would be spent for nothing.
	if err := agentconfig.CheckInstalled(); err != nil {
		return err
	}

	nd := s.GatherNodeData()
	if name != "" {
		nd.HostName = name
	}

	csrPEM, keyPEM, err := generateNodeCSR(nd.HostName)
	if err != nil {
		return fmt.Errorf("error generating mTLS CSR: %w", err)
	}

	req := NodeRequest{
		EnrollToken:  strings.TrimSpace(token),
		HostName:     strings.TrimSpace(nd.HostName),
		IPLocal:      strings.TrimSpace(nd.IPLocal),
		OS:           strings.TrimSpace(nd.OS),
		Arch:         strings.TrimSpace(nd.Arch),
		VersionAgent: strings.TrimSpace(nd.VersionAgent),
		CSRPEM:       csrPEM,
	}

	client := enrollapi.NewUserClient(api, token)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var resp NodeResponse
	_, err = client.PostJSON(ctx, "/v1/enrollments/enroll", req, &resp)
	if err != nil {
		return fmt.Errorf("enrollment failed: %w", err)
	}
	fmt.Println("💾 Saving configuration and mTLS certificates...")

	clientKey := keyPEM
	if resp.ClientKey != "" {
		clientKey = resp.ClientKey
	}

	if err := agentconfig.Save(agentconfig.AgentConfig{
		ApiToken:    resp.ApiToken,
		ApiURL:      api,
		NodeID:      resp.NodeID,
		GRPCAddress: resp.GRPCAddress,
		CACert:      resp.CACert,
		ClientCert:  resp.ClientCert,
		ClientKey:   clientKey,
	}); err != nil {
		return fmt.Errorf("error saving configuration: %w", err)
	}

	fmt.Println("✅ Configuration updated in /etc/autohost/config.yaml")
	startAgent()
	return nil
}

// startAgent enables the agent and restarts it: one that was already running would keep the old token.
// The node is enrolled by now, so a failure only prints how to do it by hand.
func startAgent() {
	const service = "autohost-agent"
	for _, action := range []string{"enable", "restart"} {
		args := []string{"systemctl", action, service}
		if os.Geteuid() != 0 {
			args = append([]string{"sudo"}, args...)
		}
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdin = os.Stdin
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Printf("⚠️  Could not %s the agent service: %v\n", action, err)
			fmt.Printf("   Run: sudo systemctl enable %s && sudo systemctl restart %s\n", service, service)
			return
		}
	}
	fmt.Println("✅ Agent restarted. The node will appear online in your panel in a few seconds.")
	fmt.Printf("   Check it with: sudo systemctl status %s\n", service)
}

func (s *EnrollService) GatherNodeData() *NodeData {
	nd := &NodeData{}
	if out, err := exec.Command("hostname").Output(); err == nil {
		nd.HostName = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("uname", "-o").Output(); err == nil {
		nd.OS = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("uname", "-m").Output(); err == nil {
		nd.Arch = strings.TrimSpace(string(out))
	}
	nd.IPLocal = DetectLocalIP()
	nd.VersionAgent = "0.1.0"
	return nd
}

func DetectLocalIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "unknown"
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}

func generateNodeCSR(hostname string) (csrPEM string, keyPEM string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}

	cn := strings.TrimSpace(hostname)
	if cn == "" {
		cn = "autohost-node"
	}

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Autohost Node"},
		},
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, priv)
	if err != nil {
		return "", "", err
	}

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}

	csrBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return string(csrBytes), string(keyBytes), nil
}
