"""Validação e extração de CNPJ, inclusive no formato alfanumérico.

Desde julho de 2026 a Receita Federal emite CNPJs com letras nas 12 primeiras
posições (IN RFB 2.229/2024). O módulo 11 continua igual, mas cada caractere vale
o seu código ASCII menos 48: "0" vale 0 e "A" vale 17. Quem ainda limpa CNPJ com
`re.sub(r"\\D", "", texto)` destrói os números novos.
"""

from __future__ import annotations

import re

_FORMATO = re.compile(r"[0-9A-Z]{12}[0-9]{2}")
_COM_PONTUACAO = re.compile(
    r"(?<![0-9A-Za-z./-])"
    r"([0-9A-Z]{2}\.[0-9A-Z]{3}\.[0-9A-Z]{3}/[0-9A-Z]{4}-[0-9]{2})"
    r"(?![0-9A-Za-z])"
)
_DIGITADO = re.compile(
    r"[0-9]+|[0-9A-Z]{2}\.?[0-9A-Z]{3}\.?[0-9A-Z]{3}/?[0-9A-Z]{4}-?[0-9]{2}", re.IGNORECASE
)
# Sem pontuação, só aceita os 14 dígitos quando a palavra "CNPJ" está por perto.
_SEM_PONTUACAO = re.compile(r"CNPJ[^0-9A-Za-z]{0,12}([0-9]{14})(?![0-9])", re.IGNORECASE)


def normalizar(texto: str) -> str:
    """Remove a pontuação e passa para maiúsculas, sem descartar letras."""
    return re.sub(r"[^0-9A-Za-z]", "", texto).upper()


def _digito(base: str) -> str:
    # Pesos de 2 a 9, da direita para a esquerda, recomeçando em 2.
    soma = sum((ord(c) - 48) * (2 + i % 8) for i, c in enumerate(reversed(base)))
    resto = soma % 11
    return "0" if resto < 2 else str(11 - resto)


def digitos_verificadores(base: str) -> str:
    """Calcula os dois dígitos a partir das 12 primeiras posições."""
    primeiro = _digito(base)
    return primeiro + _digito(base + primeiro)


def valido(texto: str) -> bool:
    cnpj = normalizar(texto)
    if not _FORMATO.fullmatch(cnpj) or len(set(cnpj)) == 1:
        return False
    return cnpj[12:] == digitos_verificadores(cnpj[:12])


def parece(texto: str) -> bool:
    """Diz se quem digitou quis escrever um CNPJ, mesmo que ele esteja errado."""
    return bool(_DIGITADO.fullmatch(texto.strip()))


def formatar(texto: str) -> str:
    c = normalizar(texto)
    if len(c) != 14:
        return texto
    return f"{c[:2]}.{c[2:5]}.{c[5:8]}/{c[8:12]}-{c[12:]}"


def raiz(texto: str) -> str:
    """As 8 primeiras posições identificam a empresa; matriz e filiais compartilham a raiz."""
    return normalizar(texto)[:8]


def extrair(texto: str) -> list[str]:
    """Encontra CNPJs válidos em texto livre, sem repetir e na ordem em que aparecem."""
    achados = [
        (m.start(1), normalizar(m.group(1)))
        for padrao in (_COM_PONTUACAO, _SEM_PONTUACAO)
        for m in padrao.finditer(texto)
    ]
    return list(dict.fromkeys(c for _, c in sorted(achados) if valido(c)))
