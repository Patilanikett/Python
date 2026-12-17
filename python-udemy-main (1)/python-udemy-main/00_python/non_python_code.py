# def make_chai():
#     if not kettle_has_water():
#         fill_kettle()
#     plug_in_kettle()
#     boil_water()
#     if not is_cup_clean():
#         wash_cup()
#     add_to_cup("tea_leaves")
#     add_to_cup("sugar")
#     pour("boiled water")
#     stir("cup")
#     serve("chai")


# make_chai()

def kettle_has_water():
    return False

def fill_kettle():
    print("Filling the kettle...")

def boil_water():
    print("Boiling water...")

def stir():
    print("Stirring the...")    

def add_tea():
    print("Adding tea...")

def serve():    
    print("Serving tea.")

def make_chai():
    if not kettle_has_water():
        fill_kettle()

    boil_water()
    add_tea()
    serve()
    stir()

make_chai()