import os
import hashlib
from rules import apply_rulesets, validations

wordlists = []

with os.scandir('wordlists') as files:
    for file in files:
        if file.is_file() and file.name.endswith('.txt'):
            wordlists.append(file)

def dictionary_attack(hash, wordlists):
    for files in wordlists:
        with open(os.path.abspath(files), encoding='utf-8', errors='ignore') as wordlist:

            for passwords in wordlist:
                md5_hash = hashlib.md5(passwords.strip().encode()).hexdigest()

                if hash == md5_hash:
                    return passwords
                

def rule_attack(hash, wordlists):
    for files in wordlists:
        with open(os.path.abspath(files), encoding='utf-8', errors='ignore') as wordlist:

            for passwords in wordlist:
                all_variants = apply_rulesets(passwords)

                for variants in all_variants:
                    md5_hash = hashlib.md5(variants.strip().encode()).hexdigest()

                    if hash == md5_hash:
                        return variants

    
process = True

while process:
    user_input = input("""Please enter what something like the following to decode your hash
md5 482c811da5d5b4bc6d497ffa98491e38

>>>>    """).strip().split()

    validity, reason = validations(user_input)
    
    if not validity:
        print(f'Invalid input: {reason}')
        continue

    hashed_password = user_input[1]

    print('Attempting dictionary attack')
    result = dictionary_attack(hash=hashed_password, wordlists=wordlists)

    if not result:
        print("Attempting mutation attack")
        result = rule_attack(hash=hashed_password.strip(), wordlists=wordlists)

    if result:
        print(f"Password discovered: {result}")
        process = False
    else:
        print("Password not found :(")
        process = False
    