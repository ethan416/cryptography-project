#!/usr/bin/python3

import json
import sys
import time
from typing import Union, Dict, List

import requests

"""
CBC Padding Oracle Attack Implementation

Performs a chosen-ciphertext attack against AES-CBC with PKCS#7 padding
by exploiting an oracle that reveals padding validity.

"""

# Create one session for each oracle request to share. This allows the
# underlying connection to be re-used, which speeds up subsequent requests!
s = requests.session()


def oracle(url: str, messages: List[bytes]) -> List[Dict[str, str]]:
    while True:
        try:
            r = s.post(url, data={"message": [m.hex() for m in messages]})
            r.raise_for_status()
            return r.json()
        # Under heavy server load, your request might time out. If this happens,
        # the function will automatically retry in 10 seconds for you.
        except requests.exceptions.RequestException as e:
            sys.stderr.write(str(e))
            sys.stderr.write("\nRetrying in 10 seconds...\n")
            time.sleep(10)
            continue
        except json.JSONDecodeError as e:
            sys.stderr.write("It's possible that the oracle server is overloaded right now, or that provided URL is wrong.\n")
            sys.stderr.write("If this keeps happening, check the URL. Perhaps your GTusername is not set.\n")
            sys.stderr.write("Retrying in 10 seconds...\n\n")
            time.sleep(10)
            continue


def paddingLength(oracle_url, blocks):
    

    current_block = blocks[-1]
    previous = blocks[-2]

    #
    changed_blocks = []
    
    size_of_block = 16
    
    # this range sets it from 1 - 16
    for padding in range(1, size_of_block + 1):
        changed = bytearray(previous)
        # starting from the last index, swapping order to find padding
        changed[-padding] = changed[-padding] ^ padding
        # this adds the ciphertext to the end to test each padding 1-16
        changed_blocks.append(bytes(changed) + current_block)
    # contains all possibilities in padding
    oracle_response = oracle(oracle_url, changed_blocks)
    
    # print dict to check what line gets mac error
   # print(oracle_response)
    
    # loops through each oracle response 1-16 to find invalid mac index to find the padding length
    i = 0
    for result in oracle_response:
        if result["status"] == "invalid_mac":
            return i
        else:
            i += 1
        # if invalid mac isnt found above, the length of padding must be 16
    return 16

def increment_and_decrypt(oracle_url, changed_block, previous, padding, block_size, index):
    # have a starting point to decrypt
    
    # this represents a block that is not the last block
    if index != block_size:
        starting_index = 0
    # this represents a block that has the padding
    else:
        starting_index = padding
    # contains decrypted ciphertext
    secret_message  = bytearray(16)
    i = 15
    while i >= starting_index:
        # guess that contains all 256 combinations of a single byte
        changed_previous_block = []
        for lucky_value in range(256):
            # copies second to last block
            brute_forced_block = bytearray(previous)
            #
            for x in range(i + 1, 16):
                # this xor fills in the correct padding to fit format
                brute_forced_block[x] = brute_forced_block[x] ^ secret_message[x] ^ (16 - i)
            # guessing to see if its correct byte
            brute_forced_block[i] = brute_forced_block[i] ^ lucky_value ^ (16 - i)
            # add it to the list of tries
            changed_previous_block.append(bytes(brute_forced_block) + changed_block)
        #
        oracle_response = oracle(oracle_url, changed_previous_block)
        j = 0
        # loop thru 
        for result in oracle_response:
            if result["status"] == "invalid_mac":
                secret_message[i] = j
                break
            j += 1
            
        # if invalid mac isnt found above, the length of padding must be 16
        i -= 1
    # needs to reverse because we were adding in reverse order
    return secret_message

def main():
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} ORACLE_URL CIPHERTEXT_HEX", file=sys.stderr)
        sys.exit(-1)
    oracle_url, message = sys.argv[1], bytes.fromhex(sys.argv[2])

    if oracle(oracle_url, [message])[0]["status"] != "valid":
        print("Message invalid", file=sys.stderr)
    

    #
    # TODO: Decrypt the message
    #
    # padding length
    # increment padding
    # truncate + repeat
    # put message in byte array
    
    # seperates the message into blocks of 16
    blocks = [message[i:i+16] for i in range(0, len(message), 16)]
    secret = []

    pl = paddingLength(oracle_url, blocks)
    
    # print(pl)
    for i in range(len(blocks)-1, 0, -1):
        # ind block 
        ind_block = increment_and_decrypt(oracle_url, blocks[i], blocks[i-1], pl, len(blocks) - 1, i)
        # add the ind block to the secret message plaintext
        secret.append(ind_block)
     
    # take out the mac and the padding: plaintext = message || hmac || padding
    hmac = 32
    # puts it in a bytes object, combines all decrypted blocks, have to reverse it since we went in reversing order
    message = b''.join(reversed(secret))
    
    final_message = message[:-hmac - pl]
    # print the final message, decode and replace invalid chars
    print(final_message.decode('utf-8', errors='replace'))

if __name__ == '__main__':
    main()
    
    
