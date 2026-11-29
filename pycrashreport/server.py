"""
Symbols of a symbolicator server.

https://github.com/netanelc305/symbolicator-server holds the symbols of scanned IPSWs, so a report
is named without the Xcode DeviceSupport or the kernelcache of its device on this host. A report
asks the server of its ``symbol_server``, which ``PYCRASHREPORT_SERVER`` sets for every report.
"""

import logging
from contextlib import contextmanager
from typing import Generator, Iterable, Optional, Tuple

from apple_symbols.remote import (
    RemoteDeviceSymbols,
    RemoteKernelSymbols,
    RemoteQuery,
)
from symbolicator_server.client import SymbolicatorClient
from symbolicator_server.exceptions import (
    IncompatibleServerError,
    ServerError,
    ServerUnreachableError,
)

from pycrashreport.symbols import SymbolServerError

logger = logging.getLogger(__name__)


@contextmanager
def _server_errors(server: str) -> Generator[None, None, None]:
    """Raise what asking the server fails with as a ``SymbolServerError``."""
    try:
        yield
    except ServerUnreachableError as e:
        raise SymbolServerError(f"Reaching {e.server} failed: {e.reason}") from e
    except IncompatibleServerError as e:
        raise SymbolServerError(
            f"{e.server} speaks version {e.server_api} of {e.route}, not {e.client_api} as "
            f"the installed symbolicator-server does"
        ) from e
    except ServerError as e:
        raise SymbolServerError(f"{server} failed: {e.message}") from e


def connect(server: str) -> SymbolicatorClient:
    """
    Get a client of the server at the given URL, e.g. ``http://localhost:3993``.

    :raises SymbolServerError: If the server cannot be reached, or does not tell its routes.
    """
    with _server_errors(server):
        return SymbolicatorClient.connect(server)


def fetch(
    query: RemoteQuery,
) -> Tuple[Optional[RemoteDeviceSymbols], Optional[RemoteKernelSymbols]]:
    """
    Ask the server for everything the symbols of the query noted, in one request. The first
    lookup in an image otherwise fetches every function of it, megabytes for a system framework.

    :returns: The userland and the kernel symbols which answer it, ``None`` for what the server
        holds none of.
    :raises SymbolServerError: If the server fails the request, or is too old to take it.
    """
    server = query.client.server
    with _server_errors(server):
        userland, kernel = query.fetch()
    if userland is None and query.userland.noted and query.device and query.build:
        logger.warning(
            f"{server} holds no symbols of {query.device} ({query.build}), "
            f"scan its IPSW to name user frames with it"
        )
    if kernel is None and query.kernel.noted:
        if query.kernelcache_uuid is not None:
            logger.warning(
                f"{server} does not hold the kernelcache {query.kernelcache_uuid}, "
                f"scan its IPSW to name kernel frames with it"
            )
        elif query.device and query.build:
            logger.warning(
                f"{server} holds no kernelcache of {query.device} ({query.build}) with "
                f"the kernel images of the report, scan its IPSW to name kernel frames with it"
            )
    return userland, kernel


def userland_symbols(
    client: SymbolicatorClient, product_type: str, build_version: str
) -> Optional[RemoteDeviceSymbols]:
    """Get the userland symbols of a device and build, ``None`` when the server holds none."""
    try:
        return RemoteDeviceSymbols.for_build(client, product_type, build_version)
    except LookupError:
        logger.warning(
            f"{client.server} holds no symbols of {product_type} ({build_version}), "
            f"scan its IPSW to name user frames with it"
        )
        return None


def kernel_symbols(
    client: SymbolicatorClient, kernelcache_uuid: str
) -> Optional[RemoteKernelSymbols]:
    """Get the symbols of a kernelcache, ``None`` when the server does not hold it."""
    try:
        symbols = RemoteKernelSymbols.for_kernelcache(client, kernelcache_uuid)
    except LookupError:
        symbols = None
    # the server answers with no images for a UUID it knows as something else
    if symbols is None or not symbols.images:
        logger.warning(
            f"{client.server} does not hold the kernelcache {kernelcache_uuid}, "
            f"scan its IPSW to name kernel frames with it"
        )
        return None
    return symbols


def kernel_symbols_of_build(
    client: SymbolicatorClient,
    product_type: str,
    build_version: str,
    image_uuids: Iterable[str],
) -> Optional[RemoteKernelSymbols]:
    """
    Get the symbols of the kernelcache of a device and build which holds the given kernel images,
    for a report which does not tell its kernelcache. ``None`` when the server holds none.
    """
    try:
        return RemoteKernelSymbols.for_build(
            client, product_type, build_version, image_uuids
        )
    except LookupError:
        logger.warning(
            f"{client.server} holds no kernelcache of {product_type} ({build_version}) with "
            f"the kernel images of the report, scan its IPSW to name kernel frames with it"
        )
        return None
