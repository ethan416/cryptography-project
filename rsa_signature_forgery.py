#!/usr/bin/python3

from roots import *

import hashlib
import base64
import sys

"""
RSA PKCS#1 v1.5 Signature Forgery (Bleichenbacher Attack)

Constructs a forged RSA signature under weak PKCS#1 v1.5 validation
using a small public exponent (e=3).
""" 


def main():
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} MESSAGE", file=sys.stderr)
        sys.exit(-1)
    message = sys.argv[1]

    #
    # TODO: Forge a signature
    #

    # first need to find the hash of the original message: encodes message to byte obj, digests into raw bytes
    hash_of_message = hashlib.sha256(message.encode()).digest()
    # exponent
    e = 3
    # this is the required format for the asn1 identifying the use of sha256 hash
    asn1_prefix = b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"
    # this is the intial prefix which ends at 0x00 which defines the start of the the asn1 prefix
    pkcs_prefix = b"\x00\x01\xFF\x00"
    # padding of 0x00 needs to be 201 because the asn1 prefix + the sha256 hash length. needs to reach 256 so with the other prefixes, 
    # it would be 201. 
    # also stated in doc
    message_with_pad = pkcs_prefix + asn1_prefix + hash_of_message + (b"\x00" * 201)
    # convert the message to integer because RSA takes int
    i_message = bytes_to_integer(message_with_pad)
    
    # we have to use the integer_nthroot function
    forged_signature, exact = integer_nthroot(i_message, e)
    # this means that result was uneven, need to take the ceiling
    if exact == False:
        forged_signature = forged_signature + 1
    
    
    print(bytes_to_base64(integer_to_bytes(forged_signature, 256)))
    

if __name__ == '__main__':
    main()
