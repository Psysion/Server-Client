from Structs import *





def send_confirm_register_header():
    response_header = ResponseHeader(VERSION, ResponseCodes.SuccessRegister.value, CLIENT_UUID_SIZE)
    packed_response_header = response_header.pack()
    return packed_response_header


def confirm_register_response(client_id):
    print("Sending register response")
    register_response = RegisterResponse(client_id)
    packed_register_response = register_response.pack()
    return packed_register_response







def send_aes_key_response(clinet_id, aes_key):
    print("Sending AES key response")
    response_header = ResponseHeader(VERSION, ResponseCodes.SendAESKey.value, CLIENT_UUID_SIZE + len(aes_key))
    packed_response_header = response_header.pack()
    send_key_response = SendAESKeyResponse(clinet_id, aes_key)
    packed_send_aes_key_response = send_key_response.pack()
    return packed_response_header, packed_send_aes_key_response

def confirm_reconnect_response(client_id, aes_key): #Same code as send_aes_key_response, since they have the same table
    print("Sending reconnect response")
    response_header = ResponseHeader(VERSION, ResponseCodes.ConfirmReconnect.value, CLIENT_UUID_SIZE + len(aes_key))
    packed_response_header = response_header.pack()
    send_aes_key_response = SendAESKeyResponse(client_id, aes_key)
    packed_send_aes_key_response = send_aes_key_response.pack()
    return packed_response_header, packed_send_aes_key_response




def valid_crc_response(client_id, content_size, file_name, crc):
    print("Sending valid CRC response")
    response_header = ResponseHeader(VERSION, ResponseCodes.FileRecValidCRC.value, CLIENT_UUID_SIZE + CONTENT_SIZE + MAX_FILENAME + CRC_SIZE)
    print("Content size", content_size)
    print("File name", file_name)
    print("CRC", crc)
    print("Client ID", client_id)
    packed_response_header = response_header.pack()
    valid_crc = ValidCRCResponse(client_id, content_size, file_name, crc)
    packed_valid_crc_response = valid_crc.pack()
    return packed_response_header, packed_valid_crc_response




def confirm_message_header():
    response_header = ResponseHeader(VERSION, ResponseCodes.ConfirmMessage.value, CLIENT_UUID_SIZE)
    packed_response_header = response_header.pack()
    return packed_response_header
def confirm_message_response(client_id):
    print("Sending confirm message response")
    response_header = ResponseHeader(VERSION, ResponseCodes.ConfirmMessage.value, CLIENT_UUID_SIZE)
    packed_response_header = response_header.pack()
    confirm_message_response = ConfirmMessageResponse(client_id)
    packed_confirm_message_response = confirm_message_response.pack()
    return packed_response_header, packed_confirm_message_response




def server_failed():
    response_header = ResponseHeader(VERSION, ResponseCodes.ServerFailed.value, 0)
    packed_response_header = response_header.pack()
    return packed_response_header



def denied_reconnect_header():
    response_header = ResponseHeader(VERSION, ResponseCodes.DeniedReconnect.value, CLIENT_UUID_SIZE)
    packed_response_header = response_header.pack()
    return packed_response_header

def denied_reconnect_response(client_id):
    denied_reconnect_response = DeniedReconnectResponse(client_id)
    packed_denied_reconnect_response = denied_reconnect_response.pack()
    return packed_denied_reconnect_response