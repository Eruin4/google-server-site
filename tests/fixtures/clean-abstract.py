from abc import ABC, abstractmethod

class Hook(ABC):
    @abstractmethod
    def renew(self):
        pass
