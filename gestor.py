"""
Interfaz de línea de comandos del mini gestor de contraseñas.

Uso:
  python gestor.py crear   [--debil]      Crea un baúl nuevo (pide maestra)
  python gestor.py agregar                 Agrega una entrada
  python gestor.py listar                  Lista los sitios guardados
  python gestor.py ver                     Muestra usuario y contraseña de un sitio

Por defecto el baúl se guarda en 'baul.json'. Con --baul se puede cambiar.
La opción --debil crea un baúl con derivación insegura (SHA-256), para los
experimentos del ataque. Sin ella, se usa Argon2id (seguro).

getpass pide la contraseña sin mostrarla en pantalla.
"""

import argparse
import getpass
import sys

import vault


def cmd_crear(args):
    kdf = "debil" if args.debil else "fuerte"
    maestra = getpass.getpass("Nueva contraseña maestra: ")
    confirmar = getpass.getpass("Confirmar contraseña maestra: ")
    if maestra != confirmar:
        print("Las contraseñas no coinciden.")
        return
    try:
        vault.crear_vault(args.baul, maestra, kdf=kdf)
    except FileExistsError as e:
        print(e)
        return
    modo = "INSEGURO (SHA-256)" if kdf == "debil" else "seguro (Argon2id)"
    print(f"Baúl creado en '{args.baul}' con modo {modo}.")


def cmd_agregar(args):
    sitio = input("Sitio (ej. gmail): ")
    usuario = input("Usuario: ")
    contrasena = getpass.getpass("Contraseña a guardar: ")
    maestra = getpass.getpass("Contraseña maestra: ")
    try:
        vault.agregar_entrada(args.baul, maestra, sitio, usuario, contrasena)
    except ValueError as e:
        print(e)
        return
    print(f"Entrada para '{sitio}' guardada.")


def cmd_listar(args):
    sitios = vault.listar_sitios(args.baul)
    if not sitios:
        print("El baúl no tiene entradas.")
        return
    print("Sitios guardados:")
    for s in sitios:
        print(" -", s)


def cmd_ver(args):
    sitio = input("Sitio a consultar: ")
    maestra = getpass.getpass("Contraseña maestra: ")
    try:
        datos = vault.obtener_entrada(args.baul, maestra, sitio)
    except ValueError as e:
        print(e)
        return
    except KeyError as e:
        print(e)
        return
    print(f"Usuario    : {datos['usuario']}")
    print(f"Contraseña : {datos['contrasena']}")


def cmd_eliminar(args):
    sitio = input("Sitio a eliminar: ")
    maestra = getpass.getpass("Contraseña maestra: ")
    try:
        vault.eliminar_entrada(args.baul, maestra, sitio)
    except (ValueError, KeyError) as e:
        print(e)
        return
    print(f"Entrada de '{sitio}' eliminada.")


def cmd_modificar(args):
    sitio = input("Sitio a modificar: ")
    usuario = input("Nuevo usuario: ")
    contrasena = getpass.getpass("Nueva contraseña a guardar: ")
    maestra = getpass.getpass("Contraseña maestra: ")
    try:
        vault.modificar_entrada(args.baul, maestra, sitio, usuario, contrasena)
    except (ValueError, KeyError) as e:
        print(e)
        return
    print(f"Entrada de '{sitio}' modificada.")


def main():
    parser = argparse.ArgumentParser(description="Mini gestor de contraseñas")
    parser.add_argument("--baul", default="baul.json",
                        help="Ruta del archivo del baúl (por defecto baul.json)")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_crear = sub.add_parser("crear", help="Crear un baúl nuevo")
    p_crear.add_argument("--debil", action="store_true",
                         help="Usar derivación insegura (SHA-256)")
    p_crear.set_defaults(func=cmd_crear)

    sub.add_parser("agregar", help="Agregar una entrada").set_defaults(func=cmd_agregar)
    sub.add_parser("listar", help="Listar los sitios").set_defaults(func=cmd_listar)
    sub.add_parser("ver", help="Ver una entrada").set_defaults(func=cmd_ver)
    sub.add_parser("eliminar", help="Eliminar una entrada").set_defaults(func=cmd_eliminar)
    sub.add_parser("modificar", help="Modificar una entrada").set_defaults(func=cmd_modificar)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
