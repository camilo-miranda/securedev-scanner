from pathlib import Path
import json
import shutil
import subprocess
from datetime import datetime, timezone


def run_tool(name: str, command: list[str], cwd: Path, output_file: Path,
             timeout: int = 600) -> dict:
    """
    Ejecuta una herramienta de análisis de seguridad y recopila sus resultados.

    Si el archivo output_file existe y contiene información, utiliza su
    contenido como fuente principal de resultados. En caso contrario,
    utiliza la salida estándar (stdout) del proceso y la almacena en
    output_file.

    También captura la salida de error (stderr) en un archivo independiente
    y, cuando el contenido obtenido es JSON válido, lo interpreta para
    construir la lista de hallazgos.

    Args:
        name (str): Nombre de la herramienta ejecutada.
        command (list[str]): Comando y argumentos para ejecutar la herramienta.
        cwd (Path): Directorio de trabajo desde el que se ejecutará el proceso.
        output_file (Path): Archivo que contiene los resultados o donde se
            almacenará stdout si no existe contenido previo.
        timeout (int, optional): Tiempo máximo de ejecución en segundos.
            Por defecto, 600 segundos.

    Returns:
        dict: Diccionario con la siguiente información:
            - tool: Nombre de la herramienta.
            - status: Estado de ejecución (completed, error,
              not_installed o timeout).
            - exit_code: Código de salida del proceso.
            - started_at: Fecha y hora de inicio en formato ISO 8601.
            - findings: Hallazgos obtenidos si el contenido es JSON válido.
            - raw_output_file: Nombre del archivo con los resultados.
            - message: Mensaje descriptivo del resultado.

    Raises:
        No propaga TimeoutExpired; lo captura y devuelve un estado timeout.
    """
    if shutil.which(command[0]) is None:
        return {"tool": name, "status": "not_installed", "findings": [],
                "message": f"No se encontró el ejecutable {command[0]}."}

    started = datetime.now(timezone.utc).isoformat()

    try:
        proc = subprocess.run(
            command, cwd=cwd, capture_output=True, text=True,
            timeout=timeout, check=False, shell=False
        )

        # Priorizar output_file si existe y tiene contenido
        if output_file.is_file() and output_file.stat().st_size > 0:
            stdout_content = output_file.read_text(encoding="utf-8")
        else:
            stdout_content = proc.stdout or ""
            output_file.write_text(stdout_content, encoding="utf-8")

        stderr_file = output_file.with_suffix(".stderr.txt")

        if proc.stderr:
            stderr_file.write_text(proc.stderr[-20000:], encoding="utf-8")

        parsed = None

        if stdout_content:
            try:
                parsed = json.loads(stdout_content)
            except json.JSONDecodeError:
                pass

        return {
            "tool": name,
            "status": "completed" if proc.returncode in (0, 1) else "error",
            "exit_code": proc.returncode,
            "started_at": started,
            "findings": parsed if parsed is not None else [],
            "raw_output_file": output_file.name,
            "message": "Ejecución finalizada."
        }

    except subprocess.TimeoutExpired:
        return {"tool": name, "status": "timeout", "findings": [],
                "message": f"Tiempo máximo excedido ({timeout}s)."}
