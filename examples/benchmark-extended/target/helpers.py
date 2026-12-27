"""Extended benchmark target: helper layer with eval/popen/template cases."""
import os


def ext_calc_user(expr):
    return eval(expr)


def ext_calc_literal(text):
    import ast
    return ast.literal_eval(text)


def ext_list_dir(name):
    return os.popen("ls " + name).read()


def ext_list_dir_safe(name):
    import shlex
    import subprocess
    argv = ["ls", *shlex.split(name)]
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def ext_format_greeting(template, name):
    return template.format(name=name)


def ext_template_note(name):
    return "hello " + str(name).replace("<", "&lt;")
