"""
Ataque de diccionario contra un baúl del gestor.

Este es el núcleo del proyecto. El atacante NO conoce la contraseña maestra.
Solo tiene el archivo del baúl (que robó, por ejemplo) y una lista de
contraseñas comunes (el diccionario). Por cada candidata del diccionario:

  1. deriva la clave con la misma función que usó el baúl (SHA-256 o Argon2id),
  2. intenta descifrar el "verificador".

Si el descifrado funciona, encontró la contraseña maestra: AES-GCM solo
descifra sin error cuando la clave es correcta. Con eso quedan expuestas
TODAS las contraseñas guardadas.

El experimento central es comparar cuánto cuesta este mismo ataque contra un
baúl débil (SHA-256) frente a uno fuerte (Argon2id).

Uso:
  python ataque.py baul.json diccionario.txt
"""

import argparse
import json
import sys
import time

import cripto


def cargar_vault(ruta: str) -> dict:
    with open(ruta, "r", encoding="utf-8") as f:
        return json.load(f)


def derivar(candidata: str, vault: dict) -> bytes:
    """Deriva la clave igual que lo hizo el baúl, según su modo."""
    sal = bytes.fromhex(vault["sal"])
    if vault["kdf"] == "debil":
        return cripto.derivar_clave_debil(candidata, sal)
    else:
        p = vault["argon2"]
        return cripto.derivar_clave_fuerte(
            candidata, sal,
            memoria_kib=p["memoria_kib"],
            iteraciones=p["iteraciones"],
            paralelismo=p["paralelismo"],
        )


def probar_candidata(candidata: str, vault: dict) -> bool:
    """Devuelve True si la candidata es la contraseña maestra."""
    clave = derivar(candidata, vault)
    v = vault["verificador"]
    try:
        cripto.descifrar(clave, bytes.fromhex(v["nonce"]),
                         bytes.fromhex(v["ct"]))
        return True          # descifró sin error => clave correcta
    except Exception:
        return False         # error InvalidTag => clave incorrecta


def atacar(ruta_vault: str, ruta_dicc: str) -> None:
    vault = cargar_vault(ruta_vault)
    modo = "SHA-256 (débil)" if vault["kdf"] == "debil" else "Argon2id (fuerte)"
    print(f"Baúl: {ruta_vault}")
    print(f"Modo de derivación: {modo}")
    print(f"Diccionario: {ruta_dicc}")
    print("-" * 50)

    inicio = time.time()
    probadas = 0
    encontrada = None

    with open(ruta_dicc, "r", encoding="utf-8", errors="ignore") as f:
        for linea in f:
            candidata = linea.rstrip("\n")
            probadas += 1

            if probar_candidata(candidata, vault):
                encontrada = candidata
                break

            # Mostrar avance de vez en cuando (útil con Argon2, que es lento).
            if probadas % 50 == 0:
                transcurrido = time.time() - inicio
                vel = probadas / transcurrido if transcurrido > 0 else 0
                print(f"  ...{probadas} probadas  ({vel:.1f} por segundo)")

    duracion = time.time() - inicio
    velocidad = probadas / duracion if duracion > 0 else 0

    print("-" * 50)
    if encontrada is not None:
        print(f"CONTRASEÑA ENCONTRADA: '{encontrada}'")
    else:
        print("No se encontró la contraseña en el diccionario.")
    print(f"Contraseñas probadas : {probadas}")
    print(f"Tiempo total         : {duracion:.3f} segundos")
    print(f"Velocidad            : {velocidad:.1f} contraseñas por segundo")


def main():
    parser = argparse.ArgumentParser(
        description="Ataque de diccionario contra un baúl del gestor")
    parser.add_argument("vault", help="Ruta del baúl a atacar (ej. baul.json)")
    parser.add_argument("diccionario", help="Ruta del diccionario (ej. diccionario.txt)")
    args = parser.parse_args()
    atacar(args.vault, args.diccionario)


if __name__ == "__main__":
    main()
