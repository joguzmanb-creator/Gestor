"""
El baúl (en inglés, vault): el archivo donde el gestor guarda todo.

Decisión de diseño importante para el proyecto
----------------------------------------------
Al crear el baúl guardamos un "verificador": ciframos una frase fija y
conocida ("GESTOR-OK-v1"). Cuando el usuario escribe su contraseña maestra,
derivamos la clave e intentamos descifrar ese verificador:
  - si funciona, la contraseña es correcta;
  - si falla (error InvalidTag), es incorrecta.

Esto es exactamente lo que ataca un diccionario: por cada contraseña
candidata, el atacante deriva la clave e intenta descifrar el verificador.
Por eso el verificador es el blanco del paso 3. Es realista: los gestores
guardan un dato así para poder decirte "contraseña incorrecta".

Formato del archivo (JSON):
{
  "version": 1,
  "kdf": "debil" | "fuerte",
  "sal": "<hex>",
  "argon2": {"memoria_kib":..., "iteraciones":..., "paralelismo":...},
  "verificador": {"nonce":"<hex>", "ct":"<hex>"},
  "entradas": [ {"sitio":"gmail", "nonce":"<hex>", "ct":"<hex>"}, ... ]
}
El 'sitio' se guarda en claro como etiqueta, para poder listar sin la
contraseña maestra. El usuario y la contraseña van cifrados juntos.
"""

import json
import os

import cripto

VERIFICADOR_TEXTO = "GESTOR-OK-v1"


# ---------------------------------------------------------------------------
# Derivación de clave según el modo del baúl
# ---------------------------------------------------------------------------

def _derivar_clave(maestra: str, vault: dict) -> bytes:
    """Deriva la clave usando la versión (débil o fuerte) que diga el baúl."""
    sal = bytes.fromhex(vault["sal"])
    if vault["kdf"] == "debil":
        return cripto.derivar_clave_debil(maestra, sal)
    elif vault["kdf"] == "fuerte":
        p = vault["argon2"]
        return cripto.derivar_clave_fuerte(
            maestra, sal,
            memoria_kib=p["memoria_kib"],
            iteraciones=p["iteraciones"],
            paralelismo=p["paralelismo"],
        )
    else:
        raise ValueError(f"Modo de derivación desconocido: {vault['kdf']}")


# ---------------------------------------------------------------------------
# Crear, abrir y guardar el baúl
# ---------------------------------------------------------------------------

def crear_vault(ruta: str, maestra: str, kdf: str = "fuerte") -> None:
    """Crea un baúl nuevo vacío, protegido por la contraseña maestra.

    kdf="fuerte" usa Argon2id (seguro); kdf="debil" usa SHA-256 (para atacar).
    """
    if os.path.exists(ruta):
        raise FileExistsError(f"Ya existe un baúl en {ruta}")

    sal = cripto.generar_sal()
    vault = {
        "version": 1,
        "kdf": kdf,
        "sal": sal.hex(),
        "argon2": {
            "memoria_kib": cripto.ARGON2_MEMORIA_KIB,
            "iteraciones": cripto.ARGON2_ITERACIONES,
            "paralelismo": cripto.ARGON2_PARALELISMO,
        },
        "entradas": [],
    }

    # Creamos el verificador cifrando la frase fija con la clave derivada.
    clave = _derivar_clave(maestra, vault)
    nonce, ct = cripto.cifrar(clave, VERIFICADOR_TEXTO)
    vault["verificador"] = {"nonce": nonce.hex(), "ct": ct.hex()}

    _guardar(ruta, vault)


def abrir_vault(ruta: str, maestra: str) -> tuple[dict, bytes]:
    """Abre el baúl y verifica la contraseña maestra.

    Devuelve (vault, clave) si la contraseña es correcta.
    Lanza ValueError si es incorrecta.
    """
    vault = _cargar(ruta)
    clave = _derivar_clave(maestra, vault)

    v = vault["verificador"]
    try:
        texto = cripto.descifrar(clave, bytes.fromhex(v["nonce"]),
                                 bytes.fromhex(v["ct"]))
    except Exception:
        raise ValueError("Contraseña maestra incorrecta")

    if texto != VERIFICADOR_TEXTO:
        raise ValueError("Contraseña maestra incorrecta")

    return vault, clave


def _guardar(ruta: str, vault: dict) -> None:
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(vault, f, indent=2, ensure_ascii=False)


def _cargar(ruta: str) -> dict:
    with open(ruta, "r", encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# Operaciones del usuario
# ---------------------------------------------------------------------------

def agregar_entrada(ruta: str, maestra: str, sitio: str,
                    usuario: str, contrasena: str) -> None:
    """Agrega una entrada nueva, cifrando usuario y contraseña juntos."""
    vault, clave = abrir_vault(ruta, maestra)

    dato = json.dumps({"usuario": usuario, "contrasena": contrasena},
                      ensure_ascii=False)
    nonce, ct = cripto.cifrar(clave, dato)
    vault["entradas"].append({
        "sitio": sitio,
        "nonce": nonce.hex(),
        "ct": ct.hex(),
    })
    _guardar(ruta, vault)


def listar_sitios(ruta: str) -> list[str]:
    """Lista los sitios guardados. NO pide contraseña maestra, porque el
    sitio está en claro. (El usuario y la contraseña siguen cifrados.)"""
    vault = _cargar(ruta)
    return [e["sitio"] for e in vault["entradas"]]


def obtener_entrada(ruta: str, maestra: str, sitio: str) -> dict:
    """Descifra y devuelve {usuario, contrasena} del sitio pedido."""
    vault, clave = abrir_vault(ruta, maestra)
    for e in vault["entradas"]:
        if e["sitio"] == sitio:
            texto = cripto.descifrar(clave, bytes.fromhex(e["nonce"]),
                                     bytes.fromhex(e["ct"]))
            return json.loads(texto)
    raise KeyError(f"No hay ninguna entrada para el sitio '{sitio}'")


def eliminar_entrada(ruta: str, maestra: str, sitio: str) -> None:
    """Elimina la entrada del sitio indicado. Pide la contraseña maestra."""
    vault, _ = abrir_vault(ruta, maestra)
    antes = len(vault["entradas"])
    vault["entradas"] = [e for e in vault["entradas"] if e["sitio"] != sitio]
    if len(vault["entradas"]) == antes:
        raise KeyError(f"No hay ninguna entrada para el sitio '{sitio}'")
    _guardar(ruta, vault)


def modificar_entrada(ruta: str, maestra: str, sitio: str,
                      usuario: str, contrasena: str) -> None:
    """Cambia el usuario y la contraseña guardados de un sitio.

    Vuelve a cifrar el dato con un nonce nuevo (nunca se reutiliza un nonce).
    """
    vault, clave = abrir_vault(ruta, maestra)
    for e in vault["entradas"]:
        if e["sitio"] == sitio:
            dato = json.dumps({"usuario": usuario, "contrasena": contrasena},
                              ensure_ascii=False)
            nonce, ct = cripto.cifrar(clave, dato)
            e["nonce"] = nonce.hex()
            e["ct"] = ct.hex()
            _guardar(ruta, vault)
            return
    raise KeyError(f"No hay ninguna entrada para el sitio '{sitio}'")
