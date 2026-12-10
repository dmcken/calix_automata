'''General exceptions'''


class CalixError(Exception):
    '''Base class for every error raised by this package.'''


class DeviceUnavailable(CalixError):
    '''The device could not be reached, or stopped responding.'''


class WrongPassword(CalixError):
    '''The device rejected the username/password.'''


class NetconfError(CalixError):
    '''The device answered a NETCONF request with an <rpc-error>.

    Attributes:
        message (str): The device's error-message text.
    '''

    def __init__(self, message: str, host: str | None = None):
        super().__init__(f'{host}: {message}' if host else message)
        self.message = message
        self.host = host


class NotFound(CalixError):
    '''A referenced object (profile, service tag action...) doesn't exist.'''


class AlreadyExists(NetconfError):
    '''A create was refused because the object already exists.'''
