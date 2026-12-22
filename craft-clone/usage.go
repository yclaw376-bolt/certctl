package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
)

var keyUsages = []struct {
	name string
	bit  x509.KeyUsage
}{
	{"digitalSignature", x509.KeyUsageDigitalSignature},
	{"contentCommitment", x509.KeyUsageContentCommitment},
	{"keyEncipherment", x509.KeyUsageKeyEncipherment},
	{"dataEncipherment", x509.KeyUsageDataEncipherment},
	{"keyAgreement", x509.KeyUsageKeyAgreement},
	{"keyCertSign", x509.KeyUsageCertSign},
	{"cRLSign", x509.KeyUsageCRLSign},
	{"encipherOnly", x509.KeyUsageEncipherOnly},
	{"decipherOnly", x509.KeyUsageDecipherOnly},
}

var extKeyUsages = []struct {
	name string
	id   x509.ExtKeyUsage
}{
	{"any", x509.ExtKeyUsageAny},
	{"serverAuth", x509.ExtKeyUsageServerAuth},
	{"clientAuth", x509.ExtKeyUsageClientAuth},
	{"codeSigning", x509.ExtKeyUsageCodeSigning},
	{"emailProtection", x509.ExtKeyUsageEmailProtection},
	{"IPSECEndSystem", x509.ExtKeyUsageIPSECEndSystem},
	{"IPSECTunnel", x509.ExtKeyUsageIPSECTunnel},
	{"IPSECUser", x509.ExtKeyUsageIPSECUser},
	{"timeStamping", x509.ExtKeyUsageTimeStamping},
	{"OCSPSigning", x509.ExtKeyUsageOCSPSigning},
	{"netscapeServerGatedCrypto", x509.ExtKeyUsageNetscapeServerGatedCrypto},
	{"microsoftServerGatedCrypto", x509.ExtKeyUsageMicrosoftServerGatedCrypto},
	{"microsoftCommercialCodeSigning", x509.ExtKeyUsageMicrosoftCommercialCodeSigning},
	{"microsoftKernelCodeSigning", x509.ExtKeyUsageMicrosoftKernelCodeSigning},
}

func keyUsageNames() []string {
	var names []string
	for _, u := range keyUsages {
		names = append(names, u.name)
	}
	return names
}

func extKeyUsageNames() []string {
	var names []string
	for _, u := range extKeyUsages {
		names = append(names, u.name)
	}
	return names
}

// parseKeyUsage reads a comma separated list; letter case is ignored.
func parseKeyUsage(text string) (x509.KeyUsage, error) {
	items, err := splitUsages(text)
	if err != nil {
		return 0, err
	}
	var usage x509.KeyUsage
next:
	for _, item := range items {
		for _, u := range keyUsages {
			if strings.EqualFold(u.name, item) {
				usage |= u.bit
				continue next
			}
		}
		return 0, fmt.Errorf("unknown key usage %q, use one of: %s", item, strings.Join(keyUsageNames(), ", "))
	}
	return usage, nil
}

// parseExtKeyUsage reads a comma separated list; letter case is ignored.
func parseExtKeyUsage(text string) ([]x509.ExtKeyUsage, error) {
	items, err := splitUsages(text)
	if err != nil {
		return nil, err
	}
	var usages []x509.ExtKeyUsage
next:
	for _, item := range items {
		for _, u := range extKeyUsages {
			if strings.EqualFold(u.name, item) {
				usages = addUsages(usages, u.id)
				continue next
			}
		}
		return nil, fmt.Errorf("unknown extended key usage %q, use one of: %s", item, strings.Join(extKeyUsageNames(), ", "))
	}
	return usages, nil
}

func splitUsages(text string) ([]string, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	items := strings.Split(text, ",")
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
		if items[i] == "" {
			return nil, errors.New("invalid usage list: it has an empty entry")
		}
	}
	return items, nil
}

func addUsages(list []x509.ExtKeyUsage, more ...x509.ExtKeyUsage) []x509.ExtKeyUsage {
	for _, u := range more {
		if !slices.Contains(list, u) {
			list = append(list, u)
		}
	}
	return list
}

// usualUsages are the usages picked for a kind of certificate.
func usualUsages(isCA bool) (x509.KeyUsage, []x509.ExtKeyUsage) {
	if isCA {
		return x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign, nil
	}
	return x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
}
