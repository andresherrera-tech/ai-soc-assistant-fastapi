# Flujo de Aprobacion Humana (Approval Gate)

## Objetivo
Garantizar que ninguna accion de contencion (bloqueo de IP, aislamiento de host, deshabilitacion de cuenta) se aplique sin revision explicita de un supervisor humano, manteniendo trazabilidad completa de extremo a extremo.

## Diagrama de flujo
1. Ingesta y Triaje L1 -> Consulta Ask AI (Read-Only).
2. El asistente sugiere una accion de contencion en texto plano.
3. El analista L1 registra la propuesta mediante `POST /api/actions` (estado `PENDING`).
4. **Approval Gate:** Un supervisor revisa el caso y ejecuta `POST /api/actions/{id}/decide`:
   - Si **rechaza**: pasa a `REJECTED` y registra el motivo en `audit_log`.
   - Si **aprueba**: pasa a `APPROVED` y el backend devuelve el runbook manual para ejecucion humana.

## Controles en cada etapa
- **Separacion de funciones (SoD):** El rol `L1` solo propone acciones; unicamente el rol `supervisor` puede aprobarlas o rechazarlas.
- **Identidad verificada por sesion:** El actor que propone y el supervisor que decide se extraen de la cookie `HttpOnly` (`SameSite=Strict`), evitando falsificaciones con `X-Analyst`.
- **Ejecucion desacoplada:** El backend nunca ejecuta comandos sobre red o endpoints; devuelve pasos manuales auditados.
