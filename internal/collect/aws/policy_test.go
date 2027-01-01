package aws

import "testing"

func TestAnalyzeTrustSameAccount(t *testing.T) {
	t.Parallel()
	_, external, _ := analyzeTrust("111122223333", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}]}`)
	if external {
		t.Fatal("same-account trust should not be external")
	}
}

func TestAnalyzePermissionsDenyIgnored(t *testing.T) {
	t.Parallel()
	doc, err := decodePolicy(`{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	admin, wildcard := analyzePermissions(nil, []policyDocument{doc})
	if admin || wildcard {
		t.Fatal("deny statements must not flag admin or wildcard")
	}
}

func TestURLEncodedPolicy(t *testing.T) {
	t.Parallel()
	doc, err := decodePolicy("%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22*%22%2C%22Resource%22%3A%22*%22%7D%5D%7D")
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := analyzePermissions(nil, []policyDocument{doc})
	if !admin {
		t.Fatal("expected admin from encoded policy")
	}
}

func TestStatementObject(t *testing.T) {
	t.Parallel()
	doc, err := decodePolicy(`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`)
	if err != nil {
		t.Fatal(err)
	}
	admin, wildcard := analyzePermissions(nil, []policyDocument{doc})
	if !admin || !wildcard {
		t.Fatalf("Statement object admin=%v wildcard=%v", admin, wildcard)
	}
	_, external, _ := analyzeTrust("111122223333", `{"Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}}`)
	if !external {
		t.Fatal("Statement object trust policy should flag external trust")
	}
}
