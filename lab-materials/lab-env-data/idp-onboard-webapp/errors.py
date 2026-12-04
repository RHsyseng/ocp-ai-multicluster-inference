"""Errors that stop an onboarding run; their text is shown to the operator."""


class OnboardingError(Exception):
    pass


class KeycloakError(OnboardingError):
    pass


class HubError(OnboardingError):
    pass
