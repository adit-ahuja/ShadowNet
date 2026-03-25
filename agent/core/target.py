from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse, urljoin


@dataclass
class Parameter:
    name: str
    location: str           # query | body | header | path | cookie
    value_sample: str = ""
    inferred_type: str = "" # string | integer | boolean | uuid | email


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    parameters: list[Parameter] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    body_sample: Optional[str] = None
    content_type: Optional[str] = None
    response_code: Optional[int] = None
    response_length: Optional[int] = None
    technologies: list[str] = field(default_factory=list)  # e.g. ["django", "postgresql"]
    requires_auth: bool = False
    in_scope: bool = True

    @property
    def path(self) -> str:
        return urlparse(self.url).path

    @property
    def base_url(self) -> str:
        p = urlparse(self.url)
        return f"{p.scheme}://{p.netloc}"

    def with_param(self, name: str, value: str) -> str:
        """Return URL with a single query param replaced."""
        from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
        parsed = urlparse(self.url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        params[name] = [value]
        new_query = urlencode({k: v[0] for k, v in params.items()})
        return urlunparse(parsed._replace(query=new_query))

    def __hash__(self):
        return hash((self.url, self.method))

    def __eq__(self, other):
        return isinstance(other, Endpoint) and self.url == other.url and self.method == other.method


@dataclass
class Target:
    base_url: str
    endpoints: list[Endpoint] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    cookies: dict[str, str] = field(default_factory=dict)
    auth_headers: dict[str, str] = field(default_factory=dict)

    # API spec if discovered
    openapi_spec: Optional[dict] = None
    graphql_schema: Optional[str] = None

    def add_endpoint(self, endpoint: Endpoint):
        if endpoint not in self.endpoints:
            self.endpoints.append(endpoint)

    @property
    def unique_paths(self) -> list[str]:
        return list({e.path for e in self.endpoints})
