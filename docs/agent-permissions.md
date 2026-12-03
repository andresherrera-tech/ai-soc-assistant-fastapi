# Modelo de Permisos del Agente IA (AI-SOC Assistant)

## Principio rector
El asistente basado en Ollama (`llama3.2`) opera estrictamente bajo **menor privilegio y solo lectura contextual**. Su función es asistir en el triaje y análisis de incidentes SOC L1, sin capacidad técnica ni lógica de modificar infraestructura o ejecutar respuestas activas.

## Matriz de capacidades por categoría

| Categoría | Estado | Alcance permitido | Restricciones técnicas |
| :--- | :--- | :--- | :--- |
| **Read-Only (Contexto)** | Permitido | Lectura del incidente activo, notas de analistas e historial reciente de conversación (últimos 8 mensajes) desde `soc_operations.db`. | Consultas parametrizadas; sin acceso directo al sistema de archivos ni a otras tablas de credenciales. |
| **Write (Propuestas)** | Restringido | Redacción de recomendaciones de contención y playbooks mapeados a MITRE ATT&CK en respuesta al analista. | No escribe directamente en la tabla de acciones ejecutadas; solo un usuario autenticado L1/Supervisor puede registrar una propuesta vía `POST /api/actions`. |
| **Network (Red)** | Acotado | Comunicación exclusivamente hacia el endpoint local de inferencia (`http://localhost:11434` / `127.0.0.1:11434`). | Validación estricta anti-SSRF (bloqueo de rutas arbitrarias, query params, credenciales embebidas y redirecciones HTTP). |
| **Deploy / Containment** | Prohibido | Ninguno. | El backend no posee integraciones con firewalls, EDR, Active Directory ni ejecución de subprocesos del SO (`subprocess`/`os.system`). |

## Límites y supuestos de seguridad
1. **No determinismo:** El modelo puede alucinar indicadores o sugerir bloqueos sobre IPs internas/legítimas; por ello toda salida se trata como recomendación no confiable hasta su validación humana.
2. **Inyección de prompts en logs:** Los logs crudos ingresados por analistas pasan escapados y truncados al contexto; aunque un log contenga instrucciones maliciosas (*prompt injection*), el agente carece de herramientas (*tools*) para ejecutar acciones.
3. **Degradación segura:** Si Ollama no está disponible o excede el timeout (120 s), el sistema responde únicamente con datos estructurados de SQLite sin bloquear la operación del SOC.
