package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Certbot runs as the Agent. Its account, keys and lock files are separate
// from the Controller's root-owned Certbot configuration.
const tunnelACMEDir = "/var/lib/wildcontrol-agent/acme"

var certificateDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validTunnelCertificateDomain(domain string) bool {
	if len(domain) > 253 || !strings.Contains(domain, ".") || net.ParseIP(domain) != nil {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if !certificateDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func tunnelCertificateName(domain string) string {
	return fmt.Sprintf("wildcontrol-%x", sha256.Sum256([]byte(domain)))
}

func tunnelCertificatePaths(domain string) (string, string) {
	bundle := tunnelACMEDir + "/issued/" + tunnelCertificateName(domain) + ".pem"
	return bundle, bundle
}

func readTunnelCertificate(domain, certPath, keyPath string) (*x509.Certificate, []byte, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := certPEM
	if certPath != keyPath {
		keyPEM, err = os.ReadFile(keyPath)
		if err != nil {
			return nil, nil, err
		}
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	chain := x509.NewCertPool()
	for _, raw := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, nil, err
		}
		chain.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: domain, Intermediates: chain}); err != nil {
		return nil, nil, err
	}
	if certPath != keyPath {
		certPEM = append(append(certPEM, '\n'), keyPEM...)
	}
	return leaf, certPEM, nil
}

// Serializing Certbot prevents two deployments from racing over the same
// account or standalone HTTP listener. Certbot retains the existing keypair
// when a renewal attempt fails.
func (r *managedRuntime) ensureTunnelCertificate(ctx context.Context, domain string, renew bool) (bool, error) {
	if domain == "" {
		return false, nil
	}
	if !validTunnelCertificateDomain(domain) {
		return false, fmt.Errorf("invalid tunnel certificate DNS name")
	}
	r.certbotMu.Lock()
	defer r.certbotMu.Unlock()
	certPath, keyPath := tunnelCertificatePaths(domain)
	before, _, err := readTunnelCertificate(domain, certPath, keyPath)
	if err == nil && (!renew || time.Until(before.NotAfter) > 30*24*time.Hour) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0700); err != nil {
		return false, err
	}
	args := []string{"certonly", "--non-interactive", "--agree-tos", "--keep-until-expiring",
		"--no-directory-hooks", "--config-dir", tunnelACMEDir + "/config",
		"--work-dir", tunnelACMEDir + "/work", "--logs-dir", tunnelACMEDir + "/logs",
		"--cert-name", tunnelCertificateName(domain), "-d", domain}
	email, err := optionalACMESetting("/etc/wildcontrol/acme-email")
	if err != nil {
		return false, err
	}
	if email != "" {
		args = append(args, "--email", email)
	} else {
		args = append(args, "--register-unsafely-without-email")
	}
	webroot, err := optionalACMESetting("/etc/wildcontrol/acme-webroot")
	if err != nil {
		return false, err
	}
	if webroot == "" {
		args = append(args, "--standalone", "--preferred-challenges", "http")
	} else {
		if !filepath.IsAbs(webroot) || filepath.Clean(webroot) == string(filepath.Separator) {
			return false, fmt.Errorf("invalid tunnel ACME webroot")
		}
		args = append(args, "--webroot", "-w", webroot)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := exec.CommandContext(ctx, "/usr/bin/certbot", args...).Run(); err != nil {
		return false, fmt.Errorf("Certbot failed for %s: check that DNS points to this node and that HTTP validation can reach TCP 80; see %s/logs", domain, tunnelACMEDir)
	}
	lineage := filepath.Join(tunnelACMEDir, "config", "live", tunnelCertificateName(domain))
	after, bundle, err := readTunnelCertificate(domain, filepath.Join(lineage, "fullchain.pem"), filepath.Join(lineage, "privkey.pem"))
	if err != nil {
		return false, fmt.Errorf("issued certificate failed TLS verification for %s: %w", domain, err)
	}
	if before != nil && bytes.Equal(before.Raw, after.Raw) {
		return false, nil
	}
	// Publish the verified chain and key together so engines never see a
	// partial Certbot update or replace their working pair on failed issuance.
	if err := atomicFile(certPath, bundle); err != nil {
		return false, err
	}
	return true, nil
}

func optionalACMESetting(path string) (string, error) {
	value, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	return strings.TrimSpace(string(value)), err
}

type tunnelCertificateRenewal struct {
	domain  string
	changed bool
	err     error
}

// Work on at most one domain at a time without blocking Agent reports.
// Process the result on the Agent loop, which owns the managed instances.
func (r *managedRuntime) renewTunnelCertificates(ctx context.Context) {
	if r.certRenewal != nil {
		select {
		case result := <-r.certRenewal:
			r.certRenewal = nil
			if result.err != nil {
				log.Printf("tunnel certificate renewal for %s: %v", result.domain, result.err)
				r.certCheckAfter[result.domain] = time.Now().Add(time.Hour)
			} else if result.changed {
				for _, instance := range r.instances {
					// WildPaqet reloads the keypair on TLS handshakes.
					if instance.Engine == WildBack && instance.manifest.Running && instance.manifest.Spec.CertificateDomain == result.domain {
						instance.stop()
						if err := instance.start(ctx); err != nil {
							log.Printf("reload tunnel certificate for %s: %v", instance.ID, err)
						}
					}
				}
			}
		default:
			return
		}
	}
	for _, instance := range r.instances {
		domain := instance.manifest.Spec.CertificateDomain
		if domain == "" || time.Now().Before(r.certCheckAfter[domain]) {
			continue
		}
		r.certCheckAfter[domain] = time.Now().Add(12 * time.Hour)
		result := make(chan tunnelCertificateRenewal, 1)
		r.certRenewal = result
		go func() {
			changed, err := r.ensureTunnelCertificate(ctx, domain, true)
			result <- tunnelCertificateRenewal{domain: domain, changed: changed, err: err}
		}()
		break
	}
}
