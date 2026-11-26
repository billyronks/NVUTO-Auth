package service

import "errors"

type JourneyState string
type JourneyEvent string

const (
	StateUnregistered     JourneyState = "unregistered"
	StatePendingVerify    JourneyState = "pending_email_verify"
	StateVerifiedActive   JourneyState = "verified_active"
	StateMFAChallenged    JourneyState = "mfa_challenged"
	StateRestrictedEnroll JourneyState = "restricted_mfa_enroll"
	StateAuthenticated    JourneyState = "authenticated"
	StateStepUpElevated   JourneyState = "stepup_elevated"
	StatePendingMFASetup  JourneyState = "pending_mfa_setup"
	StateFamilyRevoked    JourneyState = "session_family_revoked"
	StateSuspended        JourneyState = "suspended"

	EventRegister          JourneyEvent = "register"
	EventAcceptInvitation  JourneyEvent = "accept_invitation"
	EventVerifyEmail       JourneyEvent = "verify_email"
	EventPrimaryPasswordOK JourneyEvent = "primary_password_ok"
	EventMFARequired       JourneyEvent = "mfa_challenge_issued"
	EventAdminResetLogin   JourneyEvent = "admin_reset_restricted_login"
	EventVerifyMFAOK       JourneyEvent = "verify_mfa_ok"
	EventRotateRefreshOK   JourneyEvent = "rotate_refresh_ok"
	EventReuseRefresh      JourneyEvent = "reuse_consumed_refresh"
	EventStepUpOK          JourneyEvent = "stepup_ok"
	EventStartMFASetup     JourneyEvent = "start_mfa_setup"
	EventConfirmMFASetup   JourneyEvent = "confirm_mfa_setup"
	EventPasswordChanged   JourneyEvent = "password_changed_or_reset"
	EventLogout            JourneyEvent = "logout"
	EventDisableAccount    JourneyEvent = "disable_account"
)

var ErrIllegalStateTransition = errors.New("illegal authentication state transition")

type transitionKey struct {
	from  JourneyState
	event JourneyEvent
}

var authTransitionTable = map[transitionKey]JourneyState{
	{StateUnregistered, EventRegister}:            StatePendingVerify,
	{StatePendingVerify, EventVerifyEmail}:        StateVerifiedActive,
	{StatePendingVerify, EventAcceptInvitation}:   StateVerifiedActive,
	{StateVerifiedActive, EventPrimaryPasswordOK}: StateAuthenticated,
	{StateVerifiedActive, EventMFARequired}:       StateMFAChallenged,
	{StateVerifiedActive, EventAdminResetLogin}:   StateRestrictedEnroll,
	{StateMFAChallenged, EventVerifyMFAOK}:        StateAuthenticated,
	{StateRestrictedEnroll, EventStepUpOK}:        StateStepUpElevated,
	{StateRestrictedEnroll, EventLogout}:          StateFamilyRevoked,
	{StateAuthenticated, EventRotateRefreshOK}:    StateAuthenticated,
	{StateAuthenticated, EventReuseRefresh}:       StateFamilyRevoked,
	{StateAuthenticated, EventStepUpOK}:           StateStepUpElevated,
	{StateAuthenticated, EventPasswordChanged}:    StateFamilyRevoked,
	{StateAuthenticated, EventLogout}:             StateFamilyRevoked,
	{StateAuthenticated, EventDisableAccount}:     StateSuspended,
	{StateStepUpElevated, EventStartMFASetup}:     StatePendingMFASetup,
	{StateStepUpElevated, EventPasswordChanged}:   StateFamilyRevoked,
	{StatePendingMFASetup, EventConfirmMFASetup}:  StateFamilyRevoked,
}

func NextJourneyState(current JourneyState, event JourneyEvent) (JourneyState, error) {
	next, ok := authTransitionTable[transitionKey{from: current, event: event}]
	if !ok {
		return "", ErrIllegalStateTransition
	}
	return next, nil
}
