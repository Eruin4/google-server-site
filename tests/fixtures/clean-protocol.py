from typing import Protocol

class Hook(Protocol):
    def renew(self): ...
