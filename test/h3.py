# One HTTP/3 request, for e2e.js: python h3.py ADDRESS PORT DOMAIN
# Prints the status and the body. Needs aioquic.
import asyncio, ssl, sys
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        self.done = asyncio.get_event_loop().create_future()
        self.status, self.body = "", b""

    def quic_event_received(self, event):
        for e in self.h3.handle_event(event):
            if isinstance(e, HeadersReceived):
                self.status = dict(e.headers)[b":status"].decode()
            if isinstance(e, DataReceived):
                self.body += e.data
            if getattr(e, "stream_ended", False) and not self.done.done():
                self.done.set_result(None)

    async def get(self, domain):
        stream = self._quic.get_next_available_stream_id()
        self.h3.send_headers(stream, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", domain.encode()), (b":path", b"/")], end_stream=True)
        self.transmit()
        await self.done


async def main(address, port, domain):
    # The test's certificates are its own; what is checked here is the protocol.
    conf = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=domain, verify_mode=ssl.CERT_NONE)
    async with connect(address, int(port), configuration=conf, create_protocol=Client) as c:
        await c.get(domain)
        print(c.status, c.body.decode())


try:
    asyncio.run(asyncio.wait_for(main(*sys.argv[1:4]), 10))
except Exception as e:
    print("failed:", type(e).__name__, e)
