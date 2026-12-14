"""
Núcleo criptográfico del mini gestor de contraseñas.

Aquí viven las dos piezas fundamentales del proyecto:

  1. La DERIVACIÓN DE CLAVE (en inglés, Key Derivation Function o KDF):
     convertir la contraseña maestra del usuario en una clave de cifrado.
     Ofrecemos DOS versiones a propósito:
        - derivar_clave_debil   -> SHA-256 una sola vez (RÁPIDA = INSEGURA)
        - derivar_clave_fuerte  -> Argon2id (LENTA y costosa en memoria = SEGURA)
     La tesis del proyecto es mostrar, con datos medidos, por qué la versión
     lenta protege mejor.

  2. El CIFRADO de cada entrada guardada, con AES-GCM. AES-GCM es un cifrado
     "autenticado": además de ocultar el dato, genera una etiqueta (en inglés,
     tag) que detecta si alguien modificó el archivo.
"""

import hashlib
import os

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------------------
# Constantes del formato
# ---------------------------------------------------------------------------

LONGITUD_CLAVE = 32      # 32 bytes = 256 bits, el tamaño de clave para AES-256
LONGITUD_SAL = 16        # la sal (en inglés, salt) es un valor aleatorio público
LONGITUD_NONCE = 12      # el nonce recomendado para AES-GCM mide 12 bytes

# Parámetros por defecto de Argon2id. Son el "dial" que ajustaremos en el
# estudio de parámetros del paso 4.
ARGON2_MEMORIA_KIB = 64 * 1024   # 64 MB de memoria
ARGON2_ITERACIONES = 3           # número de pasadas
ARGON2_PARALELISMO = 4           # hilos internos de Argon2


# ---------------------------------------------------------------------------
# 1. Derivación de clave
# ---------------------------------------------------------------------------

def generar_sal() -> bytes:
    """Devuelve una sal aleatoria nueva.

    Usamos os.urandom, que pide bytes aleatorios al sistema operativo
    (criptográficamente seguros). La sal NO es secreta: se guarda en claro
    junto al archivo cifrado.
    """
    return os.urandom(LONGITUD_SAL)


def derivar_clave_debil(contrasena_maestra: str, sal: bytes) -> bytes:
    """VERSIÓN INSEGURA: un solo SHA-256.

    Esto representa a un gestor mal diseñado. SHA-256 es un hash muy rápido:
    un atacante con GPU puede calcular miles de millones por segundo, así que
    probar un diccionario entero es barato. Lo incluimos justamente para
    atacarlo y medir lo fácil que cae.
    """
    datos = sal + contrasena_maestra.encode("utf-8")
    return hashlib.sha256(datos).digest()


def derivar_clave_fuerte(
    contrasena_maestra: str,
    sal: bytes,
    memoria_kib: int = ARGON2_MEMORIA_KIB,
    iteraciones: int = ARGON2_ITERACIONES,
    paralelismo: int = ARGON2_PARALELISMO,
) -> bytes:
    """VERSIÓN SEGURA: Argon2id.

    Argon2id ganó la competencia de funciones de derivación de contraseñas
    (en inglés, Password Hashing Competition) en 2015. Es deliberadamente
    lenta y exige mucha memoria, de modo que cada intento le cuesta caro al
    atacante. Los tres parámetros controlan ese costo:
      - memoria_kib: cuánta memoria RAM usa cada cálculo
      - iteraciones: cuántas pasadas hace
      - paralelismo: cuántos hilos internos usa
    """
    return hash_secret_raw(
        secret=contrasena_maestra.encode("utf-8"),
        salt=sal,
        time_cost=iteraciones,
        memory_cost=memoria_kib,
        parallelism=paralelismo,
        hash_len=LONGITUD_CLAVE,
        type=Type.ID,          # Type.ID = la variante Argon2id
    )


# ---------------------------------------------------------------------------
# 2. Cifrado autenticado de una entrada
# ---------------------------------------------------------------------------

def cifrar(clave: bytes, texto_claro: str) -> tuple[bytes, bytes]:
    """Cifra un texto con AES-GCM.

    Devuelve (nonce, texto_cifrado). El nonce (en inglés, "number used once")
    es un valor aleatorio nuevo por cada cifrado; no es secreto, pero NUNCA
    debe repetirse con la misma clave. El texto cifrado ya incluye al final la
    etiqueta de autenticación.
    """
    nonce = os.urandom(LONGITUD_NONCE)
    aesgcm = AESGCM(clave)
    texto_cifrado = aesgcm.encrypt(nonce, texto_claro.encode("utf-8"), None)
    return nonce, texto_cifrado


def descifrar(clave: bytes, nonce: bytes, texto_cifrado: bytes) -> str:
    """Descifra y verifica. Si la clave es incorrecta o el dato fue
    modificado, AES-GCM lanza una excepción en vez de devolver basura.
    Esa es la propiedad de integridad que mostraremos en la demo.
    """
    aesgcm = AESGCM(clave)
    texto_claro = aesgcm.decrypt(nonce, texto_cifrado, None)
    return texto_claro.decode("utf-8")
