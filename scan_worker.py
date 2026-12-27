#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Scan worker process used by the GUI (ips_gui.py).

The GUI runs the scan in this separate process, so the asyncio event loop with
hundreds of sockets never shares the GIL with Tk: the window stays responsive
while scanning and when other programs are busy on the machine.

Protocol: the parent passes a JSON job file path; the worker prints one JSON
object per line to stdout (found open ports, progress snapshots, final result).
To stop the scan the parent creates the "stop" file named in the job.

Started either as a script (python scan_worker.py --scan-worker job.json) or
through the frozen exe (ips_scanner.exe --scan-worker job.json).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path


def _parent_alive(pid: int | None) -> bool:
    """True while the GUI process that started this worker is still running."""
    if not pid:
        return True
    if os.name == "nt":
        import ctypes

        SYNCHRONIZE = 0x00100000
        ERROR_ACCESS_DENIED = 5
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(SYNCHRONIZE, False, int(pid))
        if not handle:
            return kernel32.GetLastError() == ERROR_ACCESS_DENIED
        kernel32.CloseHandle(handle)
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def worker_main(core, job_path: str, standalone: bool = False) -> int:
    """standalone - run as the real worker process: when stopped, the results
    are reported and the process ends right away instead of waiting for the
    event loop to tear down thousands of cancelled sockets."""
    try:
        job = json.loads(Path(job_path).read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"failed to read the scan job: {exc}", file=sys.stderr)
        return 2

    if os.name == "nt":
        try:
            import ctypes

            # Below normal priority: when other programs compete for the CPU,
            # the scan gives way to them and the desktop stays responsive.
            BELOW_NORMAL_PRIORITY_CLASS = 0x00004000
            ctypes.windll.kernel32.SetPriorityClass(
                ctypes.windll.kernel32.GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS
            )
        except Exception:
            pass

    out = sys.stdout

    def emit(message: dict) -> None:
        try:
            out.write(json.dumps(message, separators=(",", ":")) + "\n")
            out.flush()
        except Exception:
            pass

    fmt = job["format"]
    result_path = Path(job["result_path"])
    details_path = Path(job["details_path"]) if job.get("details_path") else None
    stop_path = Path(job["stop_path"]) if job.get("stop_path") else None
    parent_pid = job.get("parent_pid")
    main_sink = core.AppendSink(result_path)
    details_sink = core.AppendSink(details_path) if details_path is not None else None

    def on_open(ip: str, port: int, is_new_host: bool) -> None:
        if fmt == "ip-port":
            main_sink.add(core.format_endpoint(ip, port))
        else:
            if is_new_host:
                main_sink.add(ip)
            if details_sink is not None:
                details_sink.add(core.format_endpoint(ip, port))
        emit({"t": "open", "ip": ip, "port": port})

    intervals = [
        core.Interval(version, start, end) for version, start, end in job["intervals"]
    ]
    total_probes = job["total_probes"]
    state = core.ScanState(total_probes=total_probes, total_hosts=job["host_count"])
    interrupted = False
    error = None
    finished = False
    started = time.monotonic()

    def finalize() -> None:
        # Emitted inside the event loop, before asyncio.run tears the loop down:
        # closing thousands of cancelled sockets can take seconds, and the GUI
        # should get the results right away.
        nonlocal finished, error
        if finished:
            return
        finished = True
        elapsed = time.monotonic() - started
        try:
            main_sink.flush()
            if details_sink is not None:
                details_sink.flush()
            core._rewrite_results(result_path, details_path, state.open_hosts, fmt)
        except OSError as exc:
            error = error or f"failed to write results: {exc}"
        snap = core.progress_snapshot(state, started)
        snap["elapsed"] = elapsed
        ips = sorted(state.open_hosts, key=core.ip_sort_key)
        emit(
            {
                "t": "done",
                "snap": snap,
                "interrupted": interrupted,
                "error": error,
                "ips": ips,
            }
        )

    async def runner() -> None:
        nonlocal interrupted, error
        task = asyncio.create_task(
            core.run_scan(
                core.iter_hosts(intervals),
                total_probes,
                job["ports"],
                job["timeout"],
                job["retries"],
                job["verify_timeout"],
                job["verify"],
                job["concurrency"],
                job["early_exit"],
                state,
                on_open,
                None,
                False,
                lambda snap: emit({"t": "progress", "snap": snap}),
                0.2,
            )
        )
        # Stop button, closed window, or the GUI process is gone.
        checks = 0
        while not task.done():
            checks += 1
            if (stop_path is not None and stop_path.exists()) or (
                checks % 10 == 0 and not _parent_alive(parent_pid)
            ):
                # Interrupting thousands of pending connections can take many
                # seconds, so do not wait for the tasks to unwind: the state is
                # consistent between event loop callbacks. Report it right away.
                task.cancel()
                interrupted = True
                finalize()
                if standalone:
                    try:
                        out.flush()
                        sys.stderr.flush()
                    except Exception:
                        pass
                    os._exit(0)
                return
            await asyncio.sleep(0.1)
        try:
            await task
        except asyncio.CancelledError:
            interrupted = True
        except Exception as exc:
            error = str(exc)
        finally:
            finalize()

    try:
        asyncio.run(runner())
    except asyncio.CancelledError:
        interrupted = True
    except Exception as exc:
        error = error or str(exc)
    finally:
        finalize()
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--scan-worker":
        import ips_scanner

        raise SystemExit(worker_main(ips_scanner, sys.argv[2], standalone=True))
    print("This module is started by ips_scanner.py / ips_gui.py and is not meant "
          "to be run directly.", file=sys.stderr)
    raise SystemExit(2)
