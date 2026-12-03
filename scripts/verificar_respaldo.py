"""
Verificación de respaldos (prueba de restauración).

El caso dice que "nunca se ha restaurado un respaldo". Este script compara una
carpeta original contra su copia restaurada usando SHA-256 y además detecta
señales de ransomware en el respaldo (extensiones típicas de cifrado o una
proporción anormal de archivos modificados).

Uso:
  python scripts/verificar_respaldo.py <carpeta_original> <carpeta_restaurada>
  python scripts/verificar_respaldo.py --manifiesto <carpeta>   (genera manifiesto.json)

Código de salida 0 = respaldo íntegro; 1 = diferencias; 2 = sospecha de ransomware.
"""
import hashlib
import json
import os
import sys

EXT_SOSPECHOSAS = {".locked", ".encrypted", ".crypt", ".enc", ".lockbit", ".akira", ".ryk"}


def sha256(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest()


def inventario(carpeta):
    datos = {}
    for raiz, _, archivos in os.walk(carpeta):
        for a in archivos:
            ruta = os.path.join(raiz, a)
            datos[os.path.relpath(ruta, carpeta)] = sha256(ruta)
    return datos


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--manifiesto":
        inv = inventario(sys.argv[2])
        with open("manifiesto.json", "w", encoding="utf-8") as f:
            json.dump(inv, f, indent=1)
        print(f"Manifiesto con {len(inv)} archivos guardado en manifiesto.json")
        return 0
    if len(sys.argv) != 3:
        print(__doc__)
        return 1
    orig, rest = inventario(sys.argv[1]), inventario(sys.argv[2])
    faltan = sorted(set(orig) - set(rest))
    distintos = sorted(k for k in set(orig) & set(rest) if orig[k] != rest[k])
    sospechosos = [k for k in rest if os.path.splitext(k)[1].lower() in EXT_SOSPECHOSAS]

    print(f"Archivos originales: {len(orig)} | restaurados: {len(rest)}")
    print(f"Faltantes: {len(faltan)} | con contenido distinto: {len(distintos)} | extensiones sospechosas: {len(sospechosos)}")
    for k in (faltan + distintos)[:20]:
        print("  -", k)
    if sospechosos or (orig and len(distintos) / len(orig) > 0.30):
        print("ALERTA: patrón compatible con ransomware. No uses este respaldo; restaura una versión inmutable anterior.")
        return 2
    if faltan or distintos:
        print("RESULTADO: respaldo INCOMPLETO")
        return 1
    print("RESULTADO: restauración verificada, respaldo íntegro.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
