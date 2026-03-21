import string
import itertools

def capitalise(password):
    if not password:
        return []
                
    return [password[0].upper() + password[1:]]

def add_numbers(password):
    if not password:
        return []
        
    return [password + str(n) for n in range(100)]

def add_symbols(password):
    return [password + symbols for symbols in list(string.punctuation)]

def up_and_down(password):
    return [password.upper(), password.lower()]

def symbol_replace(password):
    if not password:
        return []
    
    to_replace = {
    'a': ['4', '@', '/-\\', '^', 'α'],
    'b': ['8', '13', '|3', 'ß', '6'],
    'c': ['(', '<', '[', '©', '¢'],
    'd': ['|)', '[)', '|]', 'Ð', 'đ'],
    'e': ['3', '€', '&', '£', 'ë'],
    'f': ['|=', 'ph', 'ƒ', '/='],
    'g': ['6', '9', '&', '(_-'],
    'h': ['#', '|-|', '}{', ']-[', '4'],
    'i': ['1', '!', '|', '][', '¡'],
    'j': ['_|', '¿', ']', ';', 'ʝ'],
    'k': ['|<', '|{', 'X', '|(', 'k'],
    'l': ['1', '|_', '£', '|', '|_'],
    'm': ['/\\/\\', '|V|', '^^', 'м', '(V)'],
    'n': ['|\\|', '/\\/', '^/', 'π', 'ท'],
    'o': ['0', '()', '[]', '¤', 'ø'],
    'p': ['|*', '|>', '9', 'p', 'þ'],
    'q': ['0_', '(_,)', '9', 'q', '¶'],
    'r': ['2', '|2', '®', 'я', 'Γ'],
    's': ['5', '$', '§', 'z', 'ś'],
    't': ['7', '+', '†', '7', 'τ'],
    'u': ['|_|', 'v', 'µ', 'μ', 'บ'],
    'v': ['\\/', '|/', '√', '\\|'],
    'w': ['\\/\\/', 'vv', '\\^/', 'uu', 'พ'],
    'x': ['><', '}{', ')(', '×', '%'],
    'y': ['j', '¥', '7', 'y', 'λ'],
    'z': ['2', '7_', 'z', 's', 'ζ'],
    '1': ['I', '!', 'L', '|', '¡'],
    '2': ['Z', 'z', 'R', 'S', '²'],
    '3': ['E', 'e', 'ε', 'm', '³'],
    '4': ['A', 'a', 'h', 'y', 'h'],
    '5': ['S', 's', '$', '§', 'ś'],
    '6': ['G', 'b', 'g', 'd', 'C'],
    '7': ['T', 't', 'y', 'j', 'V'],
    '8': ['B', 'b', 'X', 'O', '∞'],
    '9': ['g', 'q', 'P', 'p', 'j'],
    '0': ['O', 'o', '()', '[]', 'Q']
    }

    variations = []

    for index, character in enumerate(password):
        if character.lower() in to_replace:

            for substitute in to_replace[character.lower()]:
                
                variant = password[:index] + substitute + password[index+1:]
                variations.append(variant)

    return variations


def apply_rulesets(password):

    all_variants = []

    checks = {
        'capitalise': (capitalise, password),
        'add numbers': (add_numbers, password),
        'add symbols': (add_symbols, password),
        'up and down': (up_and_down, password),
        'symbol replace': (symbol_replace, password)
    }
    for fields, (check, passwords) in checks.items():
       all_variants.extend(check(passwords.strip()))

    return all_variants

def validate_command(command):
    if len(command) != 2:
        return False, 'Incorrect command length'
    
    if command[0].lower() not in ['md5', 'sha-256', 'sha-3']:
        return False, f'Hash: {command[0]} does not exist'
    
    return True, ''
    

def check_md5(password):
    password = password.strip()

    if len(password) != 32:
        return False, 'Hash given is not 32 digits'
    
    if not all(x in '1234567890abcdefABCDEF' for x in password):
        return False, 'Hash given contains invalid characters for an md5 hash'
    
    return True, ''

def validations(command):
    validity, reason = validate_command(command)
    if not validity:
        return validity, reason
    
    validity, reason = check_md5(command[1])
    if not validity:
        return validity, reason
    
    return True, ''
