class Chai:
    def __init__(self, sweetness, milk_level):
        self.sweetness = sweetness
        self.milk_level = milk_level

    def Sip(self):
        print("Sipping the chai")

    def AddSugar(self, amount):
        self.sweetness += amount
        print(f"Added {amount} spoons of sugar.")
        print(f"Current sweetness: {self.sweetness}")


my_chai = Chai(sweetness=5, milk_level=3)
my_chai.AddSugar(2)