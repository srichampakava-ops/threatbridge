from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "sqlite:///data/threatbridge.db"
    data_dir: str = "data"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    cors_origin_regex: str = ""
    max_upload_mb: int = 10
    max_pdf_pages: int = 100
    max_text_chars: int = 400_000
    max_description_chars: int = 20_000
    llm_base_url: str = "https://integrate.api.nvidia.com/v1/chat/completions"
    nvidia_api_key: SecretStr | None = None  # shared fallback for NVIDIA NIM
    nvidia_api_key_analysis: SecretStr | None = None  # findings and review (Parts 2 and 3)
    nvidia_api_key_rules: SecretStr | None = None  # Sigma, YARA and SIEM rules (Parts 4 and 5)
    nvidia_api_key_playbooks: SecretStr | None = None  # playbooks (Part 6)
    groq_api_key: SecretStr | None = None  # optional Groq fallback, also kept for existing tests
    groq_api_key_analysis: SecretStr | None = None
    groq_api_key_rules: SecretStr | None = None
    groq_api_key_playbooks: SecretStr | None = None
    groq_model: str = "mistralai/mistral-large-4-1t-a52b"
    groq_reasoning_effort: str = "low"  # gpt-oss: low, medium, or high; Mistral Large 4: none or high
    groq_min_max_tokens: int = 8000  # reasoning tokens count against max_tokens when thinking is on
    daily_token_cap: int = 2_000_000  # per key: each purpose with its own key gets its own budget
    chunk_chars: int = 9_000  # long reports are split into pieces this big
    max_chunks: int = 12
    rate_limit_per_minute: int = 600  # all calls per client address per minute; 0 switches it off
    rate_limit_heavy_per_minute: int = 30  # upload, generate, convert and deploy calls per client address per minute; 0 switches it off
    rate_limit_trust_proxy: bool = False  # True only behind a proxy you control that sets X-Forwarded-For
    # Wazuh deploy (Part 4b step 2). Operator settings, never sent by the browser.
    wazuh_allow_private_targets: bool = False  # True on your own lab: lets deploy reach 10.x, 172.16.x, 192.168.x. Loopback, link-local and metadata addresses stay blocked.
    wazuh_allow_insecure_tls: bool = False  # True only for a lab manager with a self-signed certificate and no CA file
    deploy_allow_private_targets: bool = False  # same switch for Splunk, Elastic and QRadar (Wazuh's own switch still works too)
    deploy_allow_insecure_tls: bool = False  # lab only
    deploy_ca_bundle: str = ""  # path to a CA or certificate (PEM) for a lab SIEM with a self-signed certificate
    wazuh_ca_bundle: str = ""  # path to the manager's CA or certificate (PEM): the safe way to trust a self-signed lab manager

    def key_for(self, purpose: str) -> tuple[str, str]:
        """Return (key, budget name). Checks NVIDIA keys first, then Groq keys."""
        nv_own = {"analysis": self.nvidia_api_key_analysis, "rules": self.nvidia_api_key_rules,
                  "playbooks": self.nvidia_api_key_playbooks}.get(purpose)
        if nv_own is not None and nv_own.get_secret_value().strip():
            return nv_own.get_secret_value().strip(), purpose
        groq_own = {"analysis": self.groq_api_key_analysis, "rules": self.groq_api_key_rules,
                    "playbooks": self.groq_api_key_playbooks}.get(purpose)
        if groq_own is not None and groq_own.get_secret_value().strip():
            return groq_own.get_secret_value().strip(), purpose
        if self.nvidia_api_key is not None and self.nvidia_api_key.get_secret_value().strip():
            return self.nvidia_api_key.get_secret_value().strip(), "shared"
        if self.groq_api_key is not None and self.groq_api_key.get_secret_value().strip():
            return self.groq_api_key.get_secret_value().strip(), "shared"
        return "", purpose

    @property
    def origins(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings(_env_file=Settings.model_config.get("env_file"))
