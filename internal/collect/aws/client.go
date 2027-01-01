package aws

import (
	"context"
	"time"
)

// User is the subset of IAM user data the collector needs.
type User struct {
	Name    string
	ARN     string
	Created time.Time
	Tags    map[string]string
}

// AccessKey is access-key metadata. Secret values are never requested.
type AccessKey struct {
	ID       string
	Status   string
	Created  time.Time
	LastUsed *time.Time
}

// Role is the subset of IAM role data the collector needs.
type Role struct {
	Name            string
	ARN             string
	Created         time.Time
	Tags            map[string]string
	TrustPolicyJSON string
	LastUsed        *time.Time
}

// Policy is a named managed or inline policy document.
type Policy struct {
	Name     string
	Document string
}

// Client is the read-only AWS API surface used by the collector.
type Client interface {
	AccountID(ctx context.Context) (string, error)
	ListUsers(ctx context.Context) ([]User, error)
	ListAccessKeys(ctx context.Context, userName string) ([]AccessKey, error)
	ListRoles(ctx context.Context) ([]Role, error)
	UserPolicies(ctx context.Context, userName string) ([]Policy, error)
	RolePolicies(ctx context.Context, roleName string) ([]Policy, error)
	Creator(ctx context.Context, resourceName string) (string, error)
}
