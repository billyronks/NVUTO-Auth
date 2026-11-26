package service

import (
	"errors"
	"time"
)

const stepUpTTL = 5 * time.Minute

type SensitiveAction string

const (
	ActionChangePassword SensitiveAction = "change_password"
	ActionMFASetup       SensitiveAction = "mfa_setup"
	ActionMFADisable     SensitiveAction = "mfa_disable"
	ActionInviteMember   SensitiveAction = "invite_member"
	ActionAdminMFAReset  SensitiveAction = "admin_mfa_reset"
	ActionAdminUserState SensitiveAction = "admin_user_state"
	ActionDSARExport     SensitiveAction = "dsar_export"
	ActionDSARErase      SensitiveAction = "dsar_erase"
)

var requiredStepUpActions = map[SensitiveAction]bool{
	ActionChangePassword: true,
	ActionMFASetup:       true,
	ActionMFADisable:     true,
	ActionInviteMember:   true,
	ActionAdminMFAReset:  true,
	ActionAdminUserState: true,
	ActionDSARExport:     true,
	ActionDSARErase:      true,
}

func RequiresStepUp(action SensitiveAction) bool {
	return requiredStepUpActions[action]
}

func ValidateStepUpBinding(grantSessionID, activeSessionID string, grantVersion, activeVersion int, mfaEnrolled, factorVerified bool, issuedAt, now time.Time) error {
	if grantSessionID == "" || grantSessionID != activeSessionID {
		return errors.New("step-up proof is not bound to current session")
	}
	if grantVersion != activeVersion {
		return errors.New("step-up proof invalidated by credential version increment")
	}
	if mfaEnrolled && !factorVerified {
		return errors.New("enrolled MFA factor required for step-up")
	}
	if now.Before(issuedAt) || now.Sub(issuedAt) > stepUpTTL {
		return errors.New("step-up proof expired beyond 5-minute window")
	}
	return nil
}

