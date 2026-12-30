"""Regras que transformam fatos em achados, uma área por módulo."""

# Importar os módulos registra as regras; a ordem aqui é a ordem do catálogo.
from b2brecon.regras import dominio, empresa, correio, rede, site, cruzamentos  # noqa: F401, I001
from b2brecon.regras.base import CATALOGO, Regra, avaliar

__all__ = ["CATALOGO", "Regra", "avaliar"]
