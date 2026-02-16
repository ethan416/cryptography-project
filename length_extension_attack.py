#!/usr/bin/python3


import sys
from urllib.parse import quote
from pysha256 import sha256, padding

"""
Length Extension Attack Demonstration

Exploits the Merkle–Damgård construction of SHA-256 to append data to a
signed message (hash(secret || message)) without knowing the secret key.
"""

class URL:
    def __init__(self, url: str):
        # prefix is the slice of the URL from "https://" to "token=", inclusive.
        self.prefix = url[:url.find('=') + 1].replace('\\','')
        self.token = url[url.find('=') + 1:url.find('&')].replace('\\','')
        # suffix starts at the first "command=" and goes to the end of the URL
        self.suffix = url[url.find('&') + 1:].replace('\\','')

    def __str__(self) -> str:
        return f'{self.prefix}{self.token}&{self.suffix}'

    def __repr__(self) -> str:
        return f'{type(self).__name__}({str(self).__repr__()})'


def main():
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} URL_TO_EXTEND", file=sys.stderr)
        sys.exit(-1)

    url = URL(sys.argv[1])

    # Need to find the length of the original message
    message_length = 8 + len(url.suffix.encode())  

    # Finding the length of the padded message
    padded_message_len = (message_length + len(padding(message_length)))

    # creation of new sha256 at state of original token
    h2 = sha256 (
        state = bytes.fromhex(url.token), 
        count = padded_message_len
    )
    
    # Prepare for length extension

    # add the new command
    new_command = b'&command=UnlockSafes'

    # use update method
    h2.update(new_command)

    # compute the hash
    h2_token = h2.hexdigest()

    #
    # TODO: Modify the URL
    #

    url.token = h2_token

    # add padding 
    url.suffix += quote(padding(message_length)) + new_command.decode()
    print(url)


if __name__ == '__main__':
    main()
