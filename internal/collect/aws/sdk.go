package aws

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/jakekiernan/nhi-census/internal/readonly"
)

// SDKClient calls AWS using the official SDK and refuses non-allowlisted actions.
type SDKClient struct {
	IAM        *iam.Client
	STS        *sts.Client
	CloudTrail *cloudtrail.Client
}

// AccountID implements Client.
func (c *SDKClient) AccountID(ctx context.Context) (string, error) {
	if err := readonly.AllowAWSAction("GetCallerIdentity"); err != nil {
		return "", err
	}
	out, err := c.STS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", fmt.Errorf("sts GetCallerIdentity: %w", err)
	}
	return aws.ToString(out.Account), nil
}

// ListUsers implements Client.
func (c *SDKClient) ListUsers(ctx context.Context) ([]User, error) {
	if err := readonly.AllowAWSAction("ListUsers"); err != nil {
		return nil, err
	}
	var out []User
	p := iam.NewListUsersPaginator(c.IAM, &iam.ListUsersInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("iam ListUsers: %w", err)
		}
		for _, u := range page.Users {
			tags, err := c.userTags(ctx, aws.ToString(u.UserName))
			if err != nil {
				return nil, err
			}
			created := time.Time{}
			if u.CreateDate != nil {
				created = u.CreateDate.UTC()
			}
			out = append(out, User{
				Name:    aws.ToString(u.UserName),
				ARN:     aws.ToString(u.Arn),
				Created: created,
				Tags:    tags,
			})
		}
	}
	return out, nil
}

func (c *SDKClient) userTags(ctx context.Context, name string) (map[string]string, error) {
	if err := readonly.AllowAWSAction("ListUserTags"); err != nil {
		return nil, err
	}
	out, err := c.IAM.ListUserTags(ctx, &iam.ListUserTagsInput{UserName: aws.String(name)})
	if err != nil {
		return nil, fmt.Errorf("iam ListUserTags %s: %w", name, err)
	}
	return tagMap(out.Tags), nil
}

// ListAccessKeys implements Client.
func (c *SDKClient) ListAccessKeys(ctx context.Context, userName string) ([]AccessKey, error) {
	if err := readonly.AllowAWSAction("ListAccessKeys"); err != nil {
		return nil, err
	}
	out, err := c.IAM.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(userName)})
	if err != nil {
		return nil, fmt.Errorf("iam ListAccessKeys %s: %w", userName, err)
	}
	keys := make([]AccessKey, 0, len(out.AccessKeyMetadata))
	for _, k := range out.AccessKeyMetadata {
		ak := AccessKey{
			ID:     aws.ToString(k.AccessKeyId),
			Status: string(k.Status),
		}
		if k.CreateDate != nil {
			ak.Created = k.CreateDate.UTC()
		}
		if err := readonly.AllowAWSAction("GetAccessKeyLastUsed"); err != nil {
			return nil, err
		}
		used, err := c.IAM.GetAccessKeyLastUsed(ctx, &iam.GetAccessKeyLastUsedInput{AccessKeyId: k.AccessKeyId})
		if err != nil {
			return nil, fmt.Errorf("iam GetAccessKeyLastUsed %s: %w", ak.ID, err)
		}
		if used.AccessKeyLastUsed != nil && used.AccessKeyLastUsed.LastUsedDate != nil {
			t := used.AccessKeyLastUsed.LastUsedDate.UTC()
			ak.LastUsed = &t
		}
		keys = append(keys, ak)
	}
	return keys, nil
}

// ListRoles implements Client.
func (c *SDKClient) ListRoles(ctx context.Context) ([]Role, error) {
	if err := readonly.AllowAWSAction("ListRoles"); err != nil {
		return nil, err
	}
	var out []Role
	p := iam.NewListRolesPaginator(c.IAM, &iam.ListRolesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("iam ListRoles: %w", err)
		}
		for _, r := range page.Roles {
			if err := readonly.AllowAWSAction("GetRole"); err != nil {
				return nil, err
			}
			detail, err := c.IAM.GetRole(ctx, &iam.GetRoleInput{RoleName: r.RoleName})
			if err != nil {
				return nil, fmt.Errorf("iam GetRole %s: %w", aws.ToString(r.RoleName), err)
			}
			role := detail.Role
			tags, err := c.roleTags(ctx, aws.ToString(role.RoleName))
			if err != nil {
				return nil, err
			}
			item := Role{
				Name:            aws.ToString(role.RoleName),
				ARN:             aws.ToString(role.Arn),
				Tags:            tags,
				TrustPolicyJSON: aws.ToString(role.AssumeRolePolicyDocument),
			}
			if role.CreateDate != nil {
				item.Created = role.CreateDate.UTC()
			}
			if role.RoleLastUsed != nil && role.RoleLastUsed.LastUsedDate != nil {
				t := role.RoleLastUsed.LastUsedDate.UTC()
				item.LastUsed = &t
			}
			out = append(out, item)
		}
	}
	return out, nil
}

func (c *SDKClient) roleTags(ctx context.Context, name string) (map[string]string, error) {
	if err := readonly.AllowAWSAction("ListRoleTags"); err != nil {
		return nil, err
	}
	out, err := c.IAM.ListRoleTags(ctx, &iam.ListRoleTagsInput{RoleName: aws.String(name)})
	if err != nil {
		return nil, fmt.Errorf("iam ListRoleTags %s: %w", name, err)
	}
	return tagMap(out.Tags), nil
}

// UserPolicies implements Client.
func (c *SDKClient) UserPolicies(ctx context.Context, userName string) ([]Policy, error) {
	var policies []Policy
	if err := readonly.AllowAWSAction("ListAttachedUserPolicies"); err != nil {
		return nil, err
	}
	attached, err := c.IAM.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{UserName: aws.String(userName)})
	if err != nil {
		return nil, fmt.Errorf("iam ListAttachedUserPolicies %s: %w", userName, err)
	}
	for _, p := range attached.AttachedPolicies {
		doc, err := c.managedPolicy(ctx, aws.ToString(p.PolicyArn))
		if err != nil {
			return nil, err
		}
		policies = append(policies, Policy{Name: aws.ToString(p.PolicyName), Document: doc})
	}
	if err := readonly.AllowAWSAction("ListUserPolicies"); err != nil {
		return nil, err
	}
	inline, err := c.IAM.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(userName)})
	if err != nil {
		return nil, fmt.Errorf("iam ListUserPolicies %s: %w", userName, err)
	}
	for _, name := range inline.PolicyNames {
		if err := readonly.AllowAWSAction("GetUserPolicy"); err != nil {
			return nil, err
		}
		got, err := c.IAM.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(userName), PolicyName: aws.String(name)})
		if err != nil {
			return nil, fmt.Errorf("iam GetUserPolicy %s/%s: %w", userName, name, err)
		}
		policies = append(policies, Policy{Name: name, Document: aws.ToString(got.PolicyDocument)})
	}
	return policies, nil
}

// RolePolicies implements Client.
func (c *SDKClient) RolePolicies(ctx context.Context, roleName string) ([]Policy, error) {
	var policies []Policy
	if err := readonly.AllowAWSAction("ListAttachedRolePolicies"); err != nil {
		return nil, err
	}
	attached, err := c.IAM.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{RoleName: aws.String(roleName)})
	if err != nil {
		return nil, fmt.Errorf("iam ListAttachedRolePolicies %s: %w", roleName, err)
	}
	for _, p := range attached.AttachedPolicies {
		doc, err := c.managedPolicy(ctx, aws.ToString(p.PolicyArn))
		if err != nil {
			return nil, err
		}
		policies = append(policies, Policy{Name: aws.ToString(p.PolicyName), Document: doc})
	}
	if err := readonly.AllowAWSAction("ListRolePolicies"); err != nil {
		return nil, err
	}
	inline, err := c.IAM.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(roleName)})
	if err != nil {
		return nil, fmt.Errorf("iam ListRolePolicies %s: %w", roleName, err)
	}
	for _, name := range inline.PolicyNames {
		if err := readonly.AllowAWSAction("GetRolePolicy"); err != nil {
			return nil, err
		}
		got, err := c.IAM.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(roleName), PolicyName: aws.String(name)})
		if err != nil {
			return nil, fmt.Errorf("iam GetRolePolicy %s/%s: %w", roleName, name, err)
		}
		policies = append(policies, Policy{Name: name, Document: aws.ToString(got.PolicyDocument)})
	}
	return policies, nil
}

func (c *SDKClient) managedPolicy(ctx context.Context, arn string) (string, error) {
	if err := readonly.AllowAWSAction("GetPolicy"); err != nil {
		return "", err
	}
	meta, err := c.IAM.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: aws.String(arn)})
	if err != nil {
		return "", fmt.Errorf("iam GetPolicy %s: %w", arn, err)
	}
	if meta.Policy == nil || meta.Policy.DefaultVersionId == nil {
		return "", nil
	}
	if err := readonly.AllowAWSAction("GetPolicyVersion"); err != nil {
		return "", err
	}
	ver, err := c.IAM.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{
		PolicyArn: aws.String(arn),
		VersionId: meta.Policy.DefaultVersionId,
	})
	if err != nil {
		return "", fmt.Errorf("iam GetPolicyVersion %s: %w", arn, err)
	}
	if ver.PolicyVersion == nil {
		return "", nil
	}
	return aws.ToString(ver.PolicyVersion.Document), nil
}

// Creator implements Client. Missing CloudTrail permission is treated as unknown creator.
func (c *SDKClient) Creator(ctx context.Context, resourceName string) (string, error) {
	if c.CloudTrail == nil {
		return "", nil
	}
	if err := readonly.AllowAWSAction("LookupEvents"); err != nil {
		return "", err
	}
	out, err := c.CloudTrail.LookupEvents(ctx, &cloudtrail.LookupEventsInput{
		LookupAttributes: []cttypes.LookupAttribute{{
			AttributeKey:   cttypes.LookupAttributeKeyResourceName,
			AttributeValue: aws.String(resourceName),
		}},
		MaxResults: aws.Int32(10),
	})
	if err != nil {
		return "", nil
	}
	for _, ev := range out.Events {
		name := aws.ToString(ev.EventName)
		if name != "CreateUser" && name != "CreateRole" {
			continue
		}
		if user := aws.ToString(ev.Username); user != "" {
			return user, nil
		}
	}
	return "", nil
}

func tagMap(tags []iamtypes.Tag) map[string]string {
	out := make(map[string]string, len(tags))
	for _, t := range tags {
		out[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return out
}

// DecodePolicyDocument unescapes an IAM policy document when the API returns it encoded.
func DecodePolicyDocument(raw string) string {
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		return raw
	}
	if strings.HasPrefix(strings.TrimSpace(decoded), "{") {
		return decoded
	}
	return raw
}
