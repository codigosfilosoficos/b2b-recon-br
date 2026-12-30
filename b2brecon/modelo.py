"""Estruturas de dados do dossiê.

Os coletores só preenchem `Fatos`; as regras só leem `Fatos` e devolvem
`Verificacao`. Essa separação permite testar cada regra sem rede.

Em toda parte, `None` significa "não sei" e nunca "não tem".
"""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field
from typing import Any


class Severidade(enum.IntEnum):
    INFO = 0
    BAIXA = 1
    MEDIA = 2
    ALTA = 3
    CRITICA = 4

    @property
    def rotulo(self) -> str:
        return ("informativa", "baixa", "média", "alta", "crítica")[self.value]

    @property
    def chave(self) -> str:
        """Nome sem acento, usado no JSON e na linha de comando."""
        return self.name.lower()


class Situacao(str, enum.Enum):
    OK = "ok"
    FALHA = "falha"
    INCONCLUSIVA = "inconclusiva"  # a fonte falhou ou faltou informação
    PULADA = "pulada"  # exige uma opção que não foi usada
    NAO_SE_APLICA = "nao_se_aplica"


# --- Fatos coletados ---------------------------------------------------------


@dataclass
class Registro:
    """Dados do registro do domínio (RDAP ou WHOIS)."""

    origem: str
    criado: str | None = None
    expira: str | None = None
    alterado: str | None = None
    situacoes: list[str] = field(default_factory=list)
    titular_tipo: str | None = None  # "cnpj", "cpf" ou None quando o registro não informa
    titular_cnpj: str | None = None
    titular_nome: str | None = None
    registrador: str | None = None
    delegacao_assinada: bool | None = None


@dataclass
class Socio:
    nome: str
    qualificacao: str
    entrada: str | None
    pessoa_fisica: bool


@dataclass
class Empresa:
    cnpj: str
    razao_social: str
    nome_fantasia: str
    situacao: str
    situacao_desde: str | None
    situacao_motivo: str
    situacao_especial: str
    abertura: str | None
    capital: float | None
    porte: str
    natureza: str
    atividade: str
    municipio: str
    uf: str
    mei: bool
    matriz: bool
    natureza_codigo: int | None = None
    socios: list[Socio] = field(default_factory=list)

    @property
    def tem_capital(self) -> bool:
        """Só o grupo 2 da tabela de naturezas jurídicas, o das empresas, declara capital."""
        return (
            bool(self.capital)
            or self.natureza_codigo is None
            or 2000 <= self.natureza_codigo < 3000
        )


@dataclass
class Sancao:
    cadastro: str
    tipo: str
    orgao: str
    inicio: str | None
    fim: str | None


@dataclass
class DNS:
    existe: bool = True
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    mx_nulo: bool = False
    caa: list[str] | None = None
    dnssec_validado: bool | None = None


@dataclass
class SPF:
    registros: list[str]
    politica: str | None = None  # "-", "~", "?", "+" ou None quando não há "all"
    consultas: int = 0
    erros: list[str] = field(default_factory=list)
    redes: list[str] = field(default_factory=list)
    inclui: list[str] = field(default_factory=list)
    completo: bool = True


@dataclass
class DMARC:
    registro: str | None = None
    encontrado_em: str | None = None
    politica: str = ""
    subdominios: str = ""
    efetiva: str = ""  # política depois de aplicar t=y
    relatorios: bool = False
    teste: bool = False
    pct: int = 100
    repetido: bool = False


@dataclass
class ChaveDKIM:
    seletor: str
    algoritmo: str
    bits: int


@dataclass
class Email:
    spf: SPF | None = None
    dmarc: DMARC | None = None
    dkim: list[ChaveDKIM] = field(default_factory=list)
    mta_sts: bool | None = None
    tls_rpt: bool | None = None
    provedor: str | None = None


@dataclass
class IP:
    endereco: str
    asn: int | None = None
    rede: str = ""
    pais_registro: str = ""
    cdn: str | None = None


@dataclass
class Subdominio:
    """Um registro do DNS. Quando é curinga, o nome começa com "*."."""

    nome: str
    ips: list[str] = field(default_factory=list)
    cname: str | None = None
    orfao: bool = False
    interno: bool = False
    papel: str | None = None  # "teste", "administracao" ou None
    cobre: list[str] = field(default_factory=list)  # nomes que só respondem por este curinga


@dataclass
class Superficie:
    total: int = 0
    analisados: int = 0
    ativos: list[Subdominio] = field(default_factory=list)
    primeiro_certificado: str | None = None
    fontes: list[str] = field(default_factory=list)
    parcial: bool = False  # faltou o crt.sh ou havia nomes demais para analisar
    certificado_curinga: bool = False  # um certificado para "*.dominio" esconde os nomes


@dataclass
class Cookie:
    nome: str
    seguro: bool
    http_only: bool
    same_site: str


@dataclass
class Web:
    url_final: str = ""
    status: int = 0
    saltos: list[str] = field(default_factory=list)
    parada: str = ""
    titulo: str = ""
    cabecalhos: dict[str, str] = field(default_factory=dict)
    cookies: list[Cookie] = field(default_factory=list)
    tls_versao: str = ""
    tls_emissor: str = ""
    tls_expira: str | None = None
    tls_erro: str = ""
    tls_erro_codigo: int = 0
    https: bool = False
    http_redireciona: bool | None = None
    tls_antigo: bool | None = None
    security_txt: str | None = None  # "ok", "expirado", "sem contato" ou "ausente"
    wordpress: bool = False
    wp_autores: int | None = None


@dataclass
class Historico:
    primeira_captura: str | None = None
    ultima_captura: str | None = None


@dataclass
class GitHub:
    usuario: str
    tipo: str
    criado: str | None
    repositorios: int
    proprios: int | None = None
    ultimo_envio: str | None = None


@dataclass
class Fatos:
    registro: Registro | None = None
    empresa: Empresa | None = None
    empresa_inexistente: bool = False
    cnpj_consultado: str | None = None
    sancoes: list[Sancao] | None = None
    dns: DNS | None = None
    email: Email | None = None
    ips: list[IP] = field(default_factory=list)
    superficie: Superficie | None = None
    web: Web | None = None
    historico: Historico | None = None
    github: GitHub | None = None
    cnpjs_no_site: list[str] | None = None
    origem_cnpjs: str = ""
    quartas_partes: list[str] = field(default_factory=list)


# --- Resultado ---------------------------------------------------------------


@dataclass
class Contexto:
    """O que quem investiga informou na linha de comando."""

    alvo: str  # o site ou, quando só há o CNPJ, o CNPJ formatado
    dominio: str  # vazio quando só há o CNPJ
    ativo: bool = False
    plataforma: str | None = None
    cnpj: str | None = None
    fundacao: int | None = None
    contrato: float | None = None


@dataclass
class Verificacao:
    id: str
    area: str
    titulo: str
    situacao: Situacao
    evidencia: str
    severidade: Severidade = Severidade.INFO
    indicio: bool = False  # True quando a evidência sugere, mas não prova
    impacto: str = ""
    recomendacao: str = ""
    pergunta: str = ""
    referencia: str = ""


@dataclass
class Fonte:
    nome: str
    situacao: str  # "ok", "erro", "vazia" ou "pulada"
    detalhe: str = ""
    ms: int = 0
    contato_alvo: bool = False


@dataclass
class Evento:
    data: str
    texto: str
    futuro: bool = False


@dataclass
class Pergunta:
    texto: str
    motivo: str


@dataclass
class Dossie:
    versao: str
    esquema: int
    gerado_em: str
    contexto: Contexto
    fatos: Fatos
    verificacoes: list[Verificacao]
    fontes: list[Fonte]
    linha_do_tempo: list[Evento]
    indice: int
    nivel: str  # "critico", "alto", "moderado", "baixo" ou "inconclusivo"
    cobertura: int
    demonstracao: bool = False

    @property
    def risco(self) -> str:
        """Nível escrito para pessoas."""
        return "crítico" if self.nivel == "critico" else self.nivel

    @property
    def achados(self) -> list[Verificacao]:
        """Falhas, da mais grave para a menos grave; entre iguais, as comprovadas primeiro."""
        falhas = [v for v in self.verificacoes if v.situacao is Situacao.FALHA]
        return sorted(falhas, key=lambda v: (-v.severidade, v.indicio, v.id))

    def com_situacao(self, situacao: Situacao) -> list[Verificacao]:
        return [v for v in self.verificacoes if v.situacao is situacao]

    def perguntas(self, maximo: int = 8) -> list[Pergunta]:
        """O que levar à conversa com o fornecedor, começando pelo mais grave."""
        achados = [v for v in self.achados if v.pergunta and v.severidade > Severidade.INFO]
        return [Pergunta(v.pergunta, v.evidencia) for v in achados[:maximo]]

    def para_json(self) -> dict[str, Any]:
        dados = asdict(self)
        for bruto, v in zip(dados["verificacoes"], self.verificacoes):
            bruto["severidade"] = v.severidade.chave
            bruto["situacao"] = v.situacao.value
        dados["perguntas"] = [asdict(p) for p in self.perguntas()]
        return dados
