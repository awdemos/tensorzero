import type { Meta, StoryObj } from "@storybook/react-vite";
import { BarChartSkeleton } from "./chart";

const meta = {
  title: "Data Visualization/BarChartSkeleton",
  component: BarChartSkeleton,
  parameters: {
    layout: "padded",
  },
  decorators: [
    (Story) => (
      <div className="w-full max-w-4xl">
        <Story />
      </div>
    ),
  ],
} satisfies Meta<typeof BarChartSkeleton>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {
  name: "Loading State",
};
