"""The application under test: sends a code by SMS, with smpplib."""

import re
import time

import smpplib.client
import smpplib.consts
import smpplib.exceptions


def send_code(host, port, phone, code):
    """Sends the code and waits for its receipt. Returns its state, such as "DELIVRD"."""
    # smpplib raises socket.timeout after 10 seconds without news from the SMSC.
    client = smpplib.client.Client(host, port, timeout=10, allow_unknown_opt_params=True)
    accepted = []
    states = {}  # message_id to state

    def received(pdu):
        receipt = re.match(rb"id:(\S+) .*stat:(\S+)", pdu.short_message)
        if receipt:
            states[receipt.group(1)] = receipt.group(2).decode("ascii")

    client.set_message_sent_handler(lambda pdu: accepted.append(pdu.message_id))
    client.set_message_received_handler(received)

    client.connect()
    try:
        client.bind_transceiver(system_id="esme", password="secret")
        while not accepted:
            client.send_message(
                source_addr_ton=smpplib.consts.SMPP_TON_ALNUM,
                source_addr="MyApp",
                dest_addr_ton=smpplib.consts.SMPP_TON_INTL,
                dest_addr_npi=smpplib.consts.SMPP_NPI_ISDN,
                destination_addr=phone,
                short_message=f"Your code is {code}".encode("ascii"),
                registered_delivery=True,
            )
            try:
                client.read_once(auto_send_enquire_link=False)
            except smpplib.exceptions.PDUError as error:
                if error.args[1] != smpplib.consts.SMPP_ESME_RTHROTTLED:
                    raise
                time.sleep(0.5)  # too fast for the SMSC: try again
        while accepted[0] not in states:
            client.read_once(auto_send_enquire_link=False)
        client.unbind()
    finally:
        client.disconnect()
    return states[accepted[0]]
