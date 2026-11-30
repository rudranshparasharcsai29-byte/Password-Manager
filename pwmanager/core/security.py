import time
from dataclasses import dataclass, field


@dataclass
class LockoutState:
    failed_attempts: int = 0
    locked_until: float = 0.0

    def is_locked(self) -> bool:
        return time.time() < self.locked_until

    def record_failure(self, max_attempts: int = 5, lockout_seconds: int = 300) -> None:
        self.failed_attempts += 1
        if self.failed_attempts >= max_attempts:
            self.locked_until = time.time() + lockout_seconds

    def record_success(self) -> None:
        self.failed_attempts = 0
        self.locked_until = 0.0

    def remaining_lockout(self) -> int:
        if self.is_locked():
            return int(self.locked_until - time.time()) + 1
        return 0


@dataclass
class AutoLock:
    timeout_seconds: int = 300
    last_activity: float = field(default_factory=time.time)

    def update_activity(self) -> None:
        self.last_activity = time.time()

    def is_locked(self) -> bool:
        return (time.time() - self.last_activity) > self.timeout_seconds

    def remaining_seconds(self) -> int:
        elapsed = time.time() - self.last_activity
        remaining = self.timeout_seconds - elapsed
        return max(0, int(remaining))


CLIPBOARD_CLEAR_SECONDS = 30