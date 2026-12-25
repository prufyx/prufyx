// SPDX-License-Identifier: AGPL-3.0-only

package crdschema

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

const (
	removalReasonCode = "CRD_FIELD_NOT_ACCEPTED"
	maxRuleIDBytes    = 128
	maxNextBytes      = 256
)

// localReasons are the withheld reasons that concern only the item or the CRD
// they name, so a removal proven elsewhere stays proven. Every other reason
// (an unread or unparsed file, an unstable or unread line, an oversized set)
// can hide where a field is still accepted, and then no rule is stated.
var localReasons = map[string]bool{
	ReasonRename:          true,
	ReasonVersionSpecific: true,
	ReasonPreserveUnknown: true,
	ReasonMemberCharset:   true,
	ReasonMemberTooLong:   true,
	ReasonMemberAmbiguous: true,
	ReasonConversion:      true,
	ReasonPresence:        true,
}

var idUnsafeRE = regexp.MustCompile(`[^a-z0-9]+`)

func idSlug(s string) string {
	return strings.Trim(idUnsafeRE.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// removalRules states one forbid_set_member rule per custom resource kind that
// lost spec fields between the pair's two releases. A rule names the exact
// transition only: it carries no range and no crossing, because a later
// release or line may accept a field again.
func (x *Extractor) removalRules(res *Result, p extract.VersionPair) ([]extract.Candidate, error) {
	if x.component == "" {
		return nil, nil // no subject to name
	}
	for _, o := range res.Omissions {
		if !localReasons[o.Reason] {
			return nil, nil
		}
	}
	for _, e := range res.Ledger {
		if strings.HasPrefix(e.Code, ledgerReservedPrefix) {
			return nil, nil
		}
	}
	byKind := map[string][]string{}
	for _, m := range res.Fields.Members {
		parts := strings.SplitN(m, "/", 4)
		if len(parts) < 4 || parts[2] != "spec" {
			continue
		}
		key := parts[0] + "/" + parts[1]
		byKind[key] = append(byKind[key], m)
	}
	factID := "component." + x.factProject + ".crd_fields_set"
	var out []extract.Candidate
	for _, kind := range sortedKeys(byKind) {
		from, to := res.fromFileOf[kind], res.toFileOf[kind]
		if from == "" || to == "" {
			return nil, fmt.Errorf("crdschema: no source file for %s", kind)
		}
		members := byKind[kind]
		sort.Strings(members)
		for n := 0; len(members) > 0; n++ {
			chunk := members[:min(len(members), constraintengine.MaxForbiddenMembers)]
			members = members[len(chunk):]
			id := fmt.Sprintf("%s.crd-field-removal.%s.%s-to-%s", x.slug, idSlug(kind), idSlug(p.From), idSlug(p.To))
			if n > 0 {
				id = fmt.Sprintf("%s.part-%d", id, n+1)
			}
			next := fmt.Sprintf("remove or replace the listed fields in %s resources before upgrading to %s", kind, p.To)
			// An id or action over the limit states no rule; the removal stays
			// in the proof and the pair stays not attested.
			if len(id) > maxRuleIDBytes || len(next) > maxNextBytes {
				continue
			}
			out = append(out, extract.Candidate{
				Basis:   extract.BasisMechanical,
				Project: x.slug,
				Description: fmt.Sprintf("The CustomResourceDefinition of %s at %s no longer accepts spec fields that %s accepted. "+
					"Derived from the CustomResourceDefinition files of every release of both lines, for this transition only. "+
					"Enum values, other fields, conversion and stored objects are not checked.", kind, p.To, p.From),
				RequiredFacts: []extract.Fact{{
					Side: "proposed", ID: factID, Component: x.component, Type: string(constraintengine.FactSet),
					Description: fmt.Sprintf("Custom-resource spec fields that the %s resources in the complete target apply set use.", x.slug),
				}},
				Rule: extract.Rule{
					ID:           id,
					Operator:     constraintengine.OperatorForbidSetMember,
					Subject:      extract.Subject{Component: x.component, From: p.From, To: p.To},
					SetCondition: &extract.SetCondition{Side: "proposed", Component: x.component, FactID: factID, Members: append([]string(nil), chunk...)},
					ReasonCode:   removalReasonCode,
					NextAction:   next,
				},
				Sources: []extract.SourceRef{
					{ID: "crd-" + idSlug(p.From), Repo: p.Repo, Commit: p.FromCommit, Path: from},
					{ID: "crd-" + idSlug(p.To), Repo: p.Repo, Commit: p.ToCommit, Path: to},
				},
			})
		}
	}
	return out, nil
}

// fileByKind maps group/Kind to the file the side read the CRD from.
func fileByKind(s *side) map[string]string {
	out := map[string]string{}
	for _, d := range s.crds {
		out[d.group+"/"+d.kind] = d.file
	}
	return out
}
