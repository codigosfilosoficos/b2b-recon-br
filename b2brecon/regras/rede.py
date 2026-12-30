"""Regras sobre DNS, subdomínios e rede."""

from __future__ import annotations

from b2brecon.dominio import classificar
from b2brecon.modelo import Subdominio
from b2brecon.regras.base import (
    ALTA,
    BAIXA,
    INFO,
    MEDIA,
    REDE,
    Caso,
    Resultado,
    falha,
    inconclusiva,
    nao_se_aplica,
    ok,
    regra,
)
from b2brecon.texto import enumerar


@regra(
    "DNS-01",
    REDE,
    "Domínio responde no DNS",
    problema="DNS frágil ou fora do ar",
    severidades="alta (não existe), média (um servidor só)",
    impacto="Domínio fora do DNS não tem site nem e-mail. Com um servidor de nomes só, uma "
    "falha derruba tudo.",
    recomendacao="Use pelo menos dois servidores de nomes, em redes diferentes.",
    pergunta="O domínio está fora do ar de propósito? Quem administra o DNS?",
    referencia="RFC 2182",
)
def _responde(caso: Caso) -> Resultado:
    dns = caso.fatos.dns
    if dns is None:
        return inconclusiva("As consultas DNS falharam.")
    if not dns.existe:
        return falha(ALTA, "O domínio não existe no DNS.")
    if caso.contexto.plataforma:
        return nao_se_aplica(f"O DNS é da plataforma {caso.contexto.plataforma}.")
    if not dns.ns:
        return inconclusiva("O DNS não informou os servidores de nomes.")
    if len(dns.ns) == 1:
        return falha(MEDIA, f"Só um servidor de nomes: {dns.ns[0]}.")
    return ok(f"{len(dns.ns)} servidores de nomes: {enumerar(dns.ns, 4)}.")


@regra(
    "DNS-02",
    REDE,
    "DNSSEC",
    problema="Sem DNSSEC",
    severidades="informativa",
    impacto="Sem DNSSEC, uma resposta de DNS falsificada não é detectada.",
    recomendacao="Ative no provedor de DNS. No Registro.br, basta usar os servidores deles.",
    referencia="RFC 9364",
)
def _dnssec(caso: Caso) -> Resultado:
    if caso.contexto.plataforma:
        return nao_se_aplica(f"O DNS é da plataforma {caso.contexto.plataforma}.")
    registro, dns = caso.fatos.registro, caso.fatos.dns
    if (dns and dns.dnssec_validado) or (registro and registro.delegacao_assinada):
        return ok("Zona assinada.")
    if registro is None or registro.delegacao_assinada is None:
        return inconclusiva("O registro não informou se a delegação é assinada.")
    return falha(INFO, "A zona não é assinada.")


@regra(
    "DNS-03",
    REDE,
    "Emissão de certificados restrita (CAA)",
    problema="Emissão de certificados sem restrição (CAA)",
    severidades="informativa",
    impacto="Sem CAA, qualquer autoridade certificadora pode emitir certificado para o domínio.",
    recomendacao="Publique CAA apenas com as certificadoras em uso e um contato em iodef.",
    referencia="RFC 8659",
)
def _caa(caso: Caso) -> Resultado:
    dns = caso.fatos.dns
    if dns is None or dns.caa is None or not dns.existe:
        return inconclusiva("A consulta do CAA falhou.")
    if dns.caa:
        return ok(f"Restrita por {len(dns.caa)} registros CAA.")
    return falha(INFO, "O domínio não publica CAA.")


def _ativos(caso: Caso) -> list[Subdominio]:
    return caso.fatos.superficie.ativos if caso.fatos.superficie else []


def _nada_encontrado(caso: Caso) -> Resultado:
    """Só é aprovação quando havia nomes para olhar."""
    superficie = caso.fatos.superficie
    if superficie is None:
        return inconclusiva("Nenhuma fonte de subdomínios respondeu.")
    if superficie.total:
        parcial = ", em uma lista parcial" if superficie.parcial else ""
        return ok(f"Nada nos nomes analisados ({superficie.analisados}){parcial}.")
    if superficie.certificado_curinga:
        return inconclusiva("O certificado é curinga, o que esconde os nomes dos subdomínios.")
    return ok("Nenhum subdomínio aparece nos certificados públicos.")


@regra(
    "DNS-04",
    REDE,
    "Sem subdomínio órfão",
    problema="Subdomínio órfão, sujeito a sequestro",
    severidades="alta, como indício",
    impacto="O subdomínio aponta para um serviço que não existe mais. Em muitas plataformas, "
    "quem recriar esse recurso passa a publicar conteúdo no domínio do fornecedor.",
    recomendacao="Remova o CNAME ou recupere o recurso de destino.",
    pergunta="Estes subdomínios ainda são usados? Quem remove o DNS quando um serviço é desligado?",
    referencia="ATT&CK T1584.001",
)
def _orfaos(caso: Caso) -> Resultado:
    orfaos = [f"{s.nome} aponta para {s.cname}" for s in _ativos(caso) if s.orfao]
    if orfaos:
        return falha(ALTA, f"{enumerar(orfaos, 3)}, que não existe.", indicio=True)
    return _nada_encontrado(caso)


@regra(
    "DNS-05",
    REDE,
    "Sem endereço interno publicado",
    problema="Endereço interno no DNS público",
    severidades="baixa",
    impacto="Mostra a quem está de fora como a rede interna é organizada.",
    recomendacao="Use DNS interno para nomes internos.",
    pergunta="Por que nomes internos estão no DNS público?",
    referencia="RFC 1918",
)
def _internos(caso: Caso) -> Resultado:
    internos = [s.nome for s in _ativos(caso) if s.interno]
    if internos:
        return falha(BAIXA, f"Resolvem para endereço interno: {enumerar(internos, 4)}.")
    return _nada_encontrado(caso)


@regra(
    "DNS-06",
    REDE,
    "Ambientes de teste fora da internet",
    problema="Ambiente de teste exposto",
    severidades="baixa, como indício",
    impacto="Homologação costuma ter senha fraca, versão antiga e cópia de dados reais.",
    recomendacao="Restrinja por VPN ou lista de IPs, e não use dados reais em teste.",
    pergunta="Os ambientes de homologação usam dados reais de clientes? Quem consegue acessar?",
    referencia="ATT&CK T1596.003",
)
def _testes(caso: Caso) -> Resultado:
    return _por_papel(caso, "teste", "Nomes de ambiente de teste ativos no DNS")


@regra(
    "DNS-07",
    REDE,
    "Painéis administrativos fora da internet",
    problema="Painel administrativo exposto",
    severidades="baixa, como indício",
    impacto="Painel exposto é o primeiro lugar em que se testam senhas vazadas.",
    recomendacao="Restrinja por VPN ou lista de IPs e exija segundo fator.",
    pergunta="Estes painéis exigem segundo fator? O acesso é restrito por rede?",
    referencia="ATT&CK T1596.003",
)
def _paineis(caso: Caso) -> Resultado:
    return _por_papel(caso, "administracao", "Nomes de painel ou acesso remoto ativos no DNS")


def _por_papel(caso: Caso, papel: str, descricao: str) -> Resultado:
    dominio = caso.contexto.dominio
    grupos: dict[str, list[Subdominio]] = {}
    duvidosos: list[str] = []
    for s in _ativos(caso):
        if not s.ips or s.interno:
            continue
        if s.papel == papel:
            grupos.setdefault(classificar(s.nome, dominio)[1], []).append(s)
        else:
            duvidosos += [n for n in s.cobre if classificar(n, dominio)[0] == papel]
    if grupos:
        # O nome sugere a função; só um teste autorizado confirma.
        return falha(BAIXA, f"{descricao}: {enumerar(_resumir(grupos), 5)}.", indicio=True)
    if duvidosos:
        return inconclusiva(
            f"Só respondem por um curinga do DNS, e podem não existir: {enumerar(duvidosos, 4)}."
        )
    return _nada_encontrado(caso)


def _resumir(grupos: dict[str, list[Subdominio]]) -> list[str]:
    """Um item por ambiente, do maior para o menor: `hml.empresa.com.br (12 nomes e curinga)`.

    Os nomes que só respondem pelo curinga ficam fora da conta, porque podem não existir.
    """
    itens = []
    for raiz, registros in grupos.items():
        rotulo = registros[0].nome
        if len(registros) > 1:
            proprios = sum(not s.cobre for s in registros)
            partes = ["1 nome" if proprios == 1 else f"{proprios} nomes"] if proprios else []
            if proprios < len(registros):
                partes.append("curinga")
            rotulo = f"{raiz} ({' e '.join(partes)})"
        itens.append((-len(registros), rotulo))
    return [rotulo for _, rotulo in sorted(itens)]


@regra(
    "DNS-08",
    REDE,
    "Servidores atrás da CDN",
    problema="Servidor fora da proteção da CDN",
    severidades="baixa, como indício",
    impacto="O site fica protegido por uma CDN, mas estes endereços não. Se um deles for o "
    "servidor de origem, dá para atacar sem passar pela proteção.",
    recomendacao="Aceite conexões na origem só a partir da CDN.",
    pergunta="O servidor de origem aceita conexão direta ou só da CDN?",
    referencia="ATT&CK T1590.005",
)
def _fora_da_cdn(caso: Caso) -> Resultado:
    dns = caso.fatos.dns
    donos = {ip.endereco: ip for ip in caso.fatos.ips}
    if dns is None or not (dns.ipv4 or dns.ipv6):
        return inconclusiva("O endereço do site não foi resolvido.")
    do_site = [donos[e] for e in dns.ipv4 + dns.ipv6 if e in donos]
    if not any(ip.asn for ip in do_site):
        return inconclusiva("Não foi possível identificar a rede do site.")
    cdn = next((ip.cdn for ip in do_site if ip.cdn), None)
    if not cdn:
        return nao_se_aplica("O site não usa uma CDN conhecida.")
    fora = []
    for s in _ativos(caso):
        redes = [donos[ip] for ip in s.ips if ip in donos]
        # Com CNAME, o serviço costuma ser de terceiros, e não a origem do site.
        if not s.cname and redes and any(r.asn and not r.cdn for r in redes):
            fora.append(s.nome)
    email = caso.fatos.email
    for rede in email.spf.redes if email and email.spf else []:
        dono = donos.get(rede.split("/")[0])
        if dono and dono.asn and not dono.cdn:
            fora.append(f"{rede.replace('/32', '')} (no SPF)")
    if fora:
        return falha(
            BAIXA, f"O site usa {cdn}, mas ficam de fora: {enumerar(fora, 5)}.", indicio=True
        )
    return ok(f"Site atrás de {cdn}, sem outros endereços à vista.")
