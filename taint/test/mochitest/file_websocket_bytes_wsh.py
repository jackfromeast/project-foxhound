from mod_pywebsocket import msgutil


def web_socket_do_extra_handshake(request):
    pass


# Two messages in bytes, a short one and one above the limit of 1 MB.
def web_socket_transfer_data(request):
    msgutil.send_message(request, b"a message", binary=True)
    msgutil.send_message(request, b"x" * (1024 * 1024 + 1), binary=True)
