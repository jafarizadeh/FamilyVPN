"""Only fixed, non-sensitive error messages cross API/CLI boundaries."""

class Error(Exception):
    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def require(condition, code="invalid_request", message="Invalid request.", status=400):
    if not condition:
        raise Error(code, message, status)


def unavailable():
    return Error("unavailable", "Policy enforcement or configuration is unavailable.", 503)
