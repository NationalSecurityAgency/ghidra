# SoftwareModeling

## Bank-local instruction fetch

Fetch and fall-through are linear by default. To wrap within a 65816 program bank, set
`instructionBankBits=16` and `maximumInstructionLength=4` in the `.pspec` properties.
Use `Instruction.getInstructionAddresses()` for both ranges of a wrapped instruction.
