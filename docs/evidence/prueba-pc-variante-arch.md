# Evidencia de prueba en PC local (sanitizada)

- Fecha: 2026-12-30
- Repo probado: `Moriarty-Script` v2.6.0, HEAD `68e16bfb830d2bc68f11e66f4cf15b2867f318ed`
- Sistema: variante de Arch (distribución no especificada por privacidad; kernel de la variante, serie 7.4, `systemd`, NetworkManager, conexión Ethernet por cable, dnscrypt-proxy ya instalado).
- Shell del usuario: fish; el script se ejecutó con `bash` explícito.
- Alcance: primero pruebas de solo lectura y en namespace aislado; después apply real ejecutado por el usuario con sudo y un reboot completo.
- Redacción: sin hostname, usuario, MAC, IPs, IID IPv6, SSID ni rutas personales. Los valores de MAC no se incluyen; solo se registra si cambiaron o no.

## Antes del apply

| Prueba | Resultado |
|---|---|
| `bash -n` en los 10 scripts | OK |
| `make lint` (ShellCheck + shfmt) | OK, rc=0 |
| `shellcheck -S warning` | OK |
| `--help` / `--version` | rc=0, versión 2.6.0 |
| `--dry-run --yes --no-color` | rc=0; 9 fases y destinos listados; sin cambios |
| `tests/run.sh` sin root | 108 passed, 0 failed |
| `tests/run.sh` en user namespace (tmpfs en `/run/lock` y `/root`) | 155 passed, 0 failed |
| `--audit-network` | rc=0; sin root no consulta reglas de firewall (limitación documentada) |
| `--audit-security` | rc=0; microcódigo actualizado y cargado temprano en el boot |
| `--audit-time` | rc=0; daemon de tiempo por defecto activo, Chrony no instalado |
| `--audit-fingerprint` | rc=0; solo inventario |
| `--check` (sin root) | rc=0; 36 sysctl aplicados, 3 marcados «no presentes en este kernel», 0 mismatches. Ver la nota de permisos más abajo |

Nota: el sistema ya estaba aplicado antes de esta sesión, así que el apply real fue una prueba de idempotencia y persistencia, no de instalación limpia.

## Después del apply y un reboot completo

| Comprobación | Resultado |
|---|---|
| `--check` tras el reboot (con sudo) | rc=0; **39 sysctl aplicados, 0 unsupported, 0 warnings, 0 mismatches, 0 rejected** |
| Servicios | dnscrypt-proxy, systemd-resolved y NetworkManager activos; 0 unidades fallidas |
| DNS local | `dig @127.0.0.1 example.com` resuelve tras el reboot |
| Sysctls clave en runtime | `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.unprivileged_bpf_disabled=2`, `net.ipv4.conf.all.rp_filter=2`, `net.ipv6.conf.all.use_tempaddr=2` |
| Identidad por boot (journal de NetworkManager) | La MAC clonada `stable` se mantuvo estable dentro del mismo boot (misma al reconectar) y cambió al arrancar el siguiente boot |
| Restore `--dry-run` sobre el backup del apply | Lista los 9 archivos gestionados y marca servicios/sysctl como simulados; proceso terminado sin errores visibles. Restore real no ejecutado por decisión del usuario; el sistema queda aplicado tras el reboot |

## Cobertura frente a la matriz de `docs/TESTING.md`

- Cubiertos en esta variante de Arch, Ethernet por cable: persistencia tras reboot (I6) y rotación de identidad por boot / estabilidad intra-boot (I12), además del comportamiento de `--check`, `--dry-run` y las auditorías en sistema real.
- Parcial: I20 (`--dry-run` sin cambios, verificado sin apply) e I8 en su fase de inspección (`--dry-run` del restore sobre el backup real, sin aplicar todavía).
- Siguen pendientes: I1 (instalación Arch oficial limpia), I2 (Wi-Fi), I3 (IPv6 SLAAC), I4 (perfil estático), I5 (802.1X/captive portal), I7 (apply interrumpido), I8 (round-trip de restore ejecutado), I9–I11, I13–I19, I21–I24.

## Incidencias durante la prueba

- El clon de pruebas estaba en `/tmp`, que se limpia al reiniciar; el primer `--check` tras el reboot falló con rc=127 (fichero no encontrado) hasta reclonar en una ruta persistente. No fue un fallo del script sino de la ubicación del clon.
- Hallazgo de reporte: sin root, `--check` clasifica como «no presentes en este kernel» tres claves (`vm.mmap_rnd_bits`, `vm.mmap_rnd_compat_bits`, `net.core.bpf_jit_harden`) que sí existen, pero cuyos archivos en `/proc/sys` tienen permiso `0600` y no se pueden leer sin root. Con sudo el resultado es 39 aplicados y 0 unsupported. Sería más preciso distinguir «sin permiso de lectura» de «clave ausente» en el reporte de `--check`. (Corregido en el siguiente cambio: sin root ahora se reporta «exists but cannot be read without root» y `unsupported: 0`, verificado en esta máquina.)
- Los logs crudos de auditoría contienen datos del sistema (interfaces, binds, procesos); por eso esta evidencia es un resumen sanitizado y los logs crudos no deben publicarse.
