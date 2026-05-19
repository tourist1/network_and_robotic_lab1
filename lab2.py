#!/usr/bin/env python3


import pyshark


http_packets = []


OUTPUT_FILE = "http_output.txt"


def counter(packet):
  try:
    # Only process HTTP packets
    if 'HTTP' in packet:

      http_data = {}

      # Request fields (may not exist in response packets)
      if hasattr(packet.http, 'request_method'):
        http_data['method'] = packet.http.request_method
        http_data['uri'] = getattr(packet.http, 'request_uri', '')
        http_data['host'] = getattr(packet.http, 'host', '')

      # Response field
      if hasattr(packet.http, 'response_code'):
        http_data['response_code'] = packet.http.response_code
      else:
        http_data['response_code'] = ''

      http_packets.append(http_data)

  except AttributeError:
    pass


def count_http_packets():
  cap = pyshark.FileCapture('capture_ychen1.pcapng', keep_packets=False)

  cap.apply_on_packets(counter, timeout=10000)

  return len(http_packets)


def write_output():
  with open(OUTPUT_FILE, "w") as f:
    for pkt in http_packets:
      f.write(
          f"{pkt.get('method', '')}\t"
          f"{pkt.get('uri', '')}\t"
          f"{pkt.get('host', '')}\t"
          f"{pkt.get('response_code', '')}\n"
      )


count = count_http_packets()
write_output()


print("Output file:", OUTPUT_FILE)
print("HTTP packets:", count)
