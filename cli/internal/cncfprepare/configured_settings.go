// SPDX-License-Identifier: AGPL-3.0-only

package cncfprepare

// PrepareConfiguredSetting writes the input that declares one setting the
// current configuration holds: the given boolean fact, true, on the current
// side. A caller that has not seen the setting makes no call: its absence is
// never declared here.
func PrepareConfiguredSetting(component, from, to, fact string) ([]byte, error) {
	present := true
	if !validVersionSyntax(from) || !validVersionSyntax(to) {
		return nil, ErrInvalid
	}
	return marshalComponentInputBoth(component, from, to, []inputFact{{ID: fact, State: "declared", BoolValue: &present}}, nil)
}
