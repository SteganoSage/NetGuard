"""Runtime settings, read from NETGUARD_* environment variables."""

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NETGUARD_", extra="ignore")

    state_dir: Path = Path("/var/lib/netguard")
    interface: str = Field(default="wg0", pattern=r"^[A-Za-z0-9_=+.-]{1,15}$")
    apply: bool = True
    """False: change the store and config files only, never the live interface."""

    @property
    def db_path(self) -> Path:
        return self.state_dir / "peers.db"

    @property
    def events_log(self) -> Path:
        return self.state_dir / "events.jsonl"

    @property
    def server_conf(self) -> Path:
        return self.state_dir / f"{self.interface}.conf"
