package api

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// erchef creates every organization by running one declarative policy
// (oc_chef_authz_org_creator:DEFAULT_EC_EXPANDED_ORG) that writes an ACL on
// each default container, each default group and the organization itself. The
// tables below are that policy, so an org here reports and enforces what an
// erchef org does:
//
//	admins     all five permissions on every container, on the admins,
//	           clients and users groups, and on the organization;
//	           read and update on public_key_read_access
//	users      create/read/update/delete on cookbooks, data, nodes, roles,
//	           environments, policies, policy_groups, cookbook_artifacts;
//	           read and delete on clients; read on groups, containers and the
//	           organization; create on sandboxes
//	clients    read and create on nodes; read on policies, policy_groups,
//	           cookbook_artifacts, data, cookbooks, environments, roles
//	billing-admins  read and update on the billing-admins group, and nothing
//	           else (not even the admins group holds anything on it)
//
// erchef also names the creating superuser (pivotal) as an actor on every one
// of these ACLs. Here the superuser bypasses ACLs, so it is not recorded.
//
// They are applied as the fallback for an object with no stored ACL (see
// fallbackACL), so they hold for orgs whatever version created them, with no
// per-org rows to write.

// containerUserPerms and containerClientPerms are the users and clients
// groups' grants on each default container; admins hold every permission on
// all of them.
var (
	containerUserPerms = map[string][]string{
		"cookbooks":          {"create", "read", "update", "delete"},
		"data":               {"create", "read", "update", "delete"},
		"nodes":              {"create", "read", "update", "delete"},
		"roles":              {"create", "read", "update", "delete"},
		"environments":       {"create", "read", "update", "delete"},
		"policies":           {"create", "read", "update", "delete"},
		"policy_groups":      {"create", "read", "update", "delete"},
		"cookbook_artifacts": {"create", "read", "update", "delete"},
		"clients":            {"read", "delete"},
		"groups":             {"read"},
		"containers":         {"read"},
		"sandboxes":          {"create"},
	}
	containerClientPerms = map[string][]string{
		"nodes":              {"create", "read"},
		"policies":           {"read"},
		"policy_groups":      {"read"},
		"cookbook_artifacts": {"read"},
		"data":               {"read"},
		"cookbooks":          {"read"},
		"environments":       {"read"},
		"roles":              {"read"},
	}
)

// policyACL builds an ACL from group -> permissions grants, listing groups in
// the order given.
func policyACL(grants ...grant) map[string]any {
	acl := map[string]any{}
	for _, p := range aclPerms {
		groups := []string{}
		for _, g := range grants {
			if slices.Contains(g.perms, p) {
				groups = append(groups, g.group)
			}
		}
		acl[p] = typedACE(nil, nil, groups)
	}
	return acl
}

type grant struct {
	group string
	perms []string
}

// containerACL is the ACL erchef's org policy gives the named container. A
// container outside the default set (one created through POST /containers)
// takes the containers container's ACL, which is what erchef copies onto an
// object created in a container.
func containerACL(name string) map[string]any {
	if _, ok := containerUserPerms[name]; !ok {
		name = "containers"
	}
	return policyACL(
		grant{"admins", aclPerms},
		grant{"users", containerUserPerms[name]},
		grant{"clients", containerClientPerms[name]},
	)
}

// groupACL is the ACL erchef's org policy gives the named default group. A
// group created later takes the groups container's ACL as stored when it is
// created, as in erchef (see fallbackACL and grantCreator).
func groupACL(name string) map[string]any {
	switch name {
	case "admins", "clients", "users":
		return policyACL(grant{"admins", aclPerms})
	case "billing-admins":
		return policyACL(grant{"billing-admins", []string{"read", "update"}})
	case "public_key_read_access":
		return policyACL(grant{"admins", []string{"read", "update"}})
	}
	return containerACL("groups")
}

// orgACL is the ACL erchef's org policy gives the organization: everything to
// admins, read to users. Update on it is what invites, rescinds and removes
// members, so it must stay with the admins.
func orgACL() map[string]any {
	return policyACL(grant{"admins", aclPerms}, grant{"users", []string{"read"}})
}

// legacyClientsACL is the clients container ACL versions before this table
// stored at org creation: the permissive object default, which gives the
// clients group read on the clients container, with the validator on create.
//
// It is spelled out in the untyped form those versions wrote, which is what
// UpgradeOrgACLs compares bytes against; it must not follow defaultACL.
func legacyClientsACL(validator string) map[string]any {
	perm := func(actors []string, groups ...string) map[string]any {
		return map[string]any{"actors": actors, "groups": groups}
	}
	return map[string]any{
		"create": perm([]string{validator}, "admins", "users"),
		"read":   perm([]string{}, "admins", "users", "clients"),
		"update": perm([]string{}, "admins", "users"),
		"delete": perm([]string{}, "admins", "users"),
		"grant":  perm([]string{}, "admins"),
	}
}

// UpgradeOrgACLs brings the stored ACLs of an org created by an older version
// to erchef's org policy. Only the clients container ACL was ever stored at org
// creation; it is rewritten when it is still byte for byte the legacy seeded
// form, so an ACL an operator has since changed is left as they set it. Every
// other default container, group and the organization had no stored ACL and
// already falls back to the policy table. It is idempotent.
func UpgradeOrgACLs(org *store.Org) error {
	validator := org.Name() + "-validator"
	key := aclKey("containers", "clients")
	raw, ok, err := org.Get("acls", key)
	if err != nil || !ok {
		return err
	}
	if !bytes.Equal(raw, mustEncode(legacyClientsACL(validator))) {
		return nil
	}
	return org.Put("acls", key, mustEncode(containerACL("clients")))
}

// validatorCreateUpgrade records UpgradeValidatorCreate in upgradesColl.
const validatorCreateUpgrade = "validator_create"

// UpgradeValidatorCreate makes the validator flag alone decide who registers
// clients in an org from before it did, as in erchef. Those versions put the
// org's validator on create in the clients container's ACL when they created
// the org, and that entry was its right to register clients. It would outlive
// the flag, so it is taken off, and the rest of the ACL left as it is.
//
// It returns the other clients flagged validator, sorted: the flag gave them
// nothing before, and a client could set its own until 0.23.1, so an admin
// should hear of them. It does all this once per org, so that an admin may add
// the validator back. It must run after UpgradeACLActors, which types the list
// it edits.
func UpgradeValidatorCreate(org *store.Org) (flagged []string, err error) {
	if _, done, err := org.Get(upgradesColl, validatorCreateUpgrade); err != nil || done {
		return nil, err
	}
	validator := org.Name() + "-validator"
	key := aclKey("containers", "clients")
	raw, ok, err := org.Get("acls", key)
	if err != nil {
		return nil, err
	}
	var acl map[string]any
	if ok && json.Unmarshal(raw, &acl) == nil {
		if ace, ok := acl["create"].(map[string]any); ok {
			users, clients, groups := aceMembers(ace)
			if slices.Contains(clients, validator) {
				kept := slices.DeleteFunc(slices.Clone(clients), func(c string) bool { return c == validator })
				acl["create"] = typedACE(users, kept, groups)
				if err := org.Put("acls", key, mustEncode(acl)); err != nil {
					return nil, err
				}
			}
		}
	}
	if err := org.Range("clients", func(name string, raw []byte) bool {
		if name != validator && flaggedValidator(raw) {
			flagged = append(flagged, name)
		}
		return true
	}); err != nil {
		return nil, err
	}
	slices.Sort(flagged)
	return flagged, org.Put(upgradesColl, validatorCreateUpgrade, []byte(`{}`))
}

// UpgradeValidatorClientACLs takes the org's validators off the stored ACLs of
// its other clients. Versions before it granted a validator, as creator, every
// permission on each client it registered, which let anyone with the validator
// key add a key to those clients; erchef creates them as the authz superuser
// and the validator holds nothing on them. A validator is a client flagged
// validator or the org's validator by name: those versions let it register
// clients by that name, so it is taken off even if its flag was cleared. A
// validator's own ACL keeps it, and ACLs of other object types are left alone. It is idempotent, and on a store with
// nothing to convert it reads the clients and acls collections once and writes
// nothing. It must run after UpgradeACLActors, which types the clients lists
// it edits.
func UpgradeValidatorClientACLs(org *store.Org) error {
	var validators []string
	orgValidator := org.Name() + "-validator"
	if err := org.Range("clients", func(key string, raw []byte) bool {
		if key == orgValidator {
			validators = append(validators, key)
			return true
		}
		if flaggedValidator(raw) {
			validators = append(validators, key)
		}
		return true
	}); err != nil || len(validators) == 0 {
		return err
	}
	isValidator := func(client string) bool { return slices.Contains(validators, client) }

	stale := map[string][]byte{}
	if err := org.Range("acls", func(key string, raw []byte) bool {
		self, ok := strings.CutPrefix(key, "clients/")
		if !ok {
			return true
		}
		for _, v := range validators {
			if v != self && bytes.Contains(raw, []byte(`"`+v+`"`)) {
				stale[key] = bytes.Clone(raw)
				break
			}
		}
		return true
	}); err != nil {
		return err
	}
	for key, raw := range stale {
		self := strings.TrimPrefix(key, "clients/")
		var acl map[string]any
		if json.Unmarshal(raw, &acl) != nil {
			continue
		}
		changed := false
		for _, perm := range aclPerms {
			ace, ok := acl[perm].(map[string]any)
			if !ok {
				continue
			}
			users, clients, groups := aceMembers(ace)
			kept := slices.DeleteFunc(slices.Clone(clients), func(c string) bool { return c != self && isValidator(c) })
			if len(kept) != len(clients) {
				acl[perm] = typedACE(users, kept, groups)
				changed = true
			}
		}
		if !changed {
			continue
		}
		if err := org.Put("acls", key, mustEncode(acl)); err != nil {
			return err
		}
	}
	return nil
}
