"""Inside the Firefox container: localhost:8081 → the bench's web server, so the pages have the bench's own origin
(http://localhost:8081, a secure context for Firefox, as https is on a real site)."""
import asyncio


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


async def handle(reader, writer):
    try:
        up_reader, up_writer = await asyncio.open_connection("web", 80)
    except OSError:
        writer.close()
        return
    await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", 8081)
    async with server:
        await server.serve_forever()


asyncio.run(main())
