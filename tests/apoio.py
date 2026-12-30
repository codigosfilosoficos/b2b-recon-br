"""Substitutos da rede para os testes. Nenhum teste acessa a internet."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from b2brecon.coleta import Meios
from b2brecon.dns import ErroDNS, Registro, Resolvedor, RespostaDNS
from b2brecon.modelo import Contexto
from b2brecon.rede import ClienteAlvo, ClienteFontes, ErroFonte, Resposta
from b2brecon.whois import ClienteWhois

AGORA = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
CNPJ_A = "12ABC34501DE35"  # exemplo oficial da Receita
CNPJ_B = "ZZFICTIC000108"


class FontesFalsas(ClienteFontes):
    """Responde pelo começo da URL. Uma exceção no lugar da resposta é lançada."""

    def __init__(self, respostas=None):
        super().__init__(1, lambda _: None)
        self.respostas = respostas or {}
        self.pedidos = []

    def obter(self, url, **opcoes):
        self.pedidos.append((url, opcoes))
        for prefixo, resposta in self.respostas.items():
            if url.startswith(prefixo):
                if isinstance(resposta, Exception):
                    raise resposta
                corpo = resposta if isinstance(resposta, bytes) else json.dumps(resposta).encode()
                return Resposta(200, url, corpo)
        raise ErroFonte("sem resposta preparada")


class DNSFalso(Resolvedor):
    """Zona em memória: {("nome", "TIPO"): [valores]}. Um valor None simula falha.

    Um nome "*.x" funciona como curinga, com as regras do RFC 4592.
    """

    def __init__(self, zona=None, autenticada=False):
        super().__init__(ClienteFontes(1))
        self.zona = zona or {}
        self.autenticada = autenticada

    def consultar(self, nome, tipo):
        dono = nome.lower().rstrip(".")
        valores = self.zona.get((dono, tipo), [])
        if valores is None:
            raise ErroDNS("DNS: tempo esgotado")
        if not self._existe(dono):
            dono = self._curinga(dono)
            valores = self.zona.get((dono, tipo), [])
        if isinstance(valores, RespostaDNS):
            return valores
        existe = self._existe(dono)
        registros = []
        for v in valores:
            preferencia, valor = v if isinstance(v, tuple) else (0, v)
            registros.append(Registro(nome, tipo, valor, preferencia))
        return RespostaDNS(0 if existe else 3, self.autenticada, registros)

    def _existe(self, nome):
        return any(n == nome or n.endswith("." + nome) for n, _ in self.zona)

    def _curinga(self, nome):
        """O curinga só vale logo abaixo do ancestral mais próximo que existe."""
        while "." in nome and not self._existe(nome):
            nome = nome.split(".", 1)[1]
        return f"*.{nome}"


class AlvoFalso(ClienteAlvo):
    """Site em memória: {"url": Visita ou exceção}."""

    def __init__(self, paginas=None, tls_antigo=False):
        super().__init__(lambda _: [])
        self.paginas = paginas or {}
        self.tls_antigo = tls_antigo
        self.visitas = []

    def visitar(self, url):
        self.visitas.append(url)
        visita = self.paginas.get(url, ErroFonte("sem conexão"))
        if isinstance(visita, Exception):
            raise visita
        return visita

    def aceita_tls_antigo(self, host):
        return self.tls_antigo


class WhoisFalso(ClienteWhois):
    def __init__(self, respostas=None):
        super().__init__(1)
        self.respostas = respostas or {}

    def perguntar(self, servidor, consulta):
        if servidor not in self.respostas:
            raise ErroFonte(f"WHOIS em {servidor}: sem conexão")
        return self.respostas[servidor]

    @staticmethod
    def _publico(servidor):
        return True


def montar(dominio="empresa.com.br", *, fontes=None, zona=None, alvo=None, whois=None, **contexto):
    contexto.setdefault("alvo", dominio)
    return Meios(
        contexto=Contexto(dominio=dominio, **contexto),
        fontes=FontesFalsas(fontes),
        dns=zona if isinstance(zona, Resolvedor) else DNSFalso(zona),
        alvo=alvo or AlvoFalso(),
        whois=WhoisFalso(whois),
        agora=AGORA,
    )
